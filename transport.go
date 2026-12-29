package ldap

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrTransportClosed is returned by [Transport] methods after [Transport.Close]
// has been called.
var ErrTransportClosed = errors.New("ldap: transport closed")

// Dial connects to rawURL using a default [Dialer] and returns a new
// [*ClientSession].
func Dial(ctx context.Context, rawURL string) (*ClientSession, error) {
	return (&Dialer{}).Dial(ctx, rawURL)
}

// Dialer opens [*ClientSession] connections over the network.
//
// The zero value is ready to use with default network and session settings.
// Callers must not modify exported fields concurrently with [Dialer.Dial].
type Dialer struct {
	// DialContext optionally specifies a dial function for creating new
	// network connections. If nil, a zero-value [net.Dialer] is used.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// TLSConfig optionally configures TLS for ldaps URLs and when StartTLS is
	// true. If ServerName is empty, the host from the URL is used.
	TLSConfig *tls.Config

	// StartTLS requires a StartTLS upgrade on connections that do not already
	// use TLS.
	StartTLS bool

	ClientSessionConfig
}

// Dial opens a new [*ClientSession] to rawURL.
//
// Supported URL schemes are:
//   - "ldap://host[:port]" (default port 389),
//   - "ldaps://host[:port]" (default port 636, implicit TLS),
//   - "ldapi:///path/to/socket" or "ldapi://%2Fpath%2Fto%2Fsocket" (Unix domain socket).
//
// When [Dialer.StartTLS] is true and TLS is not already active, Dial requires
// the StartTLS upgrade to succeed and closes the connection if it fails.
func (d *Dialer) Dial(ctx context.Context, rawURL string) (*ClientSession, error) {
	target, err := parseDialURL(rawURL)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	dialFn := d.DialContext
	if dialFn == nil {
		dialFn = (&net.Dialer{}).DialContext
	}
	conn, err := dialFn(ctx, target.network, target.addr)
	if err != nil {
		return nil, err
	}
	if target.implicitTLS {
		conn = tls.Client(conn, d.tlsConfig(target.serverName))
	}

	sess, err := NewClientSession(ctx, conn, &d.ClientSessionConfig)
	if err != nil {
		return nil, err
	}
	if _, hasTLS := sess.TLSConnectionState(); d.StartTLS && !hasTLS {
		if err := sess.StartTLS(ctx, d.tlsConfig(target.serverName)); err != nil {
			_ = sess.Close()
			return nil, err
		}
	}
	return sess, nil
}

// tlsConfig returns a cloned [tls.Config] with ServerName defaulted to
// serverName when empty.
func (d *Dialer) tlsConfig(serverName string) *tls.Config {
	var cfg *tls.Config
	if d.TLSConfig != nil {
		cfg = d.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	cfg.ServerName = cmp.Or(cfg.ServerName, serverName)
	return cfg
}

// dialTarget holds the resolved network address and TLS mode for a dial URL.
type dialTarget struct {
	network     string
	addr        string
	serverName  string
	implicitTLS bool
}

// parseDialURL parses an ldap, ldaps, or ldapi server URL into a dialTarget.
func parseDialURL(rawURL string) (dialTarget, error) {
	if rawURL == "" {
		return dialTarget{}, errors.New("ldap: empty URL")
	}

	// Handle ldapi before url.Parse because net/url rejects percent-encoded
	// slashes (%2F) in the host component (OpenLDAP ldapi convention).
	if len(rawURL) >= len("ldapi://") && strings.EqualFold(rawURL[:len("ldapi://")], "ldapi://") {
		rest := rawURL[len("ldapi://"):]
		if rest == "" {
			return dialTarget{}, errors.New("ldap: missing socket path in ldapi URL")
		}
		if strings.ContainsAny(rest, "?#") {
			return dialTarget{}, errors.New("ldap: ldapi URL must not contain query or fragment")
		}
		if !strings.HasPrefix(rest, "/") && strings.Contains(rest, "/") {
			return dialTarget{}, errors.New("ldap: invalid ldapi URL")
		}
		path, err := url.PathUnescape(rest)
		if err != nil {
			return dialTarget{}, fmt.Errorf("ldap: invalid ldapi URL: %w", err)
		}
		return dialTarget{network: "unix", addr: path}, nil
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return dialTarget{}, err
	}
	if u.Scheme != "ldap" && u.Scheme != "ldaps" {
		return dialTarget{}, fmt.Errorf("ldap: unsupported URL scheme %q", u.Scheme)
	}
	if u.Opaque != "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return dialTarget{}, errors.New("ldap: URL must only specify scheme, host, and optional port")
	}
	host := u.Hostname()
	if host == "" {
		return dialTarget{}, errors.New("ldap: missing host in URL")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "ldaps" {
			port = "636"
		} else {
			port = "389"
		}
	}
	return dialTarget{
		network:     "tcp",
		addr:        net.JoinHostPort(host, port),
		serverName:  host,
		implicitTLS: u.Scheme == "ldaps",
	}, nil
}

const defaultTransportIdleTimeout = 90 * time.Second

// transportDial tracks an in-flight shared dial on a [Transport].
type transportDial struct {
	ctx     context.Context //nolint:containedctx // transportDial owns the shared dial lifecycle context.
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
	sess    *ClientSession
	err     error
}

// Transport manages a persistent LDAP client connection for a single LDAP
// server. The connection is automatically mapped to multiple LDAP sessions as
// needed. Transport is safe for concurrent use by multiple goroutines.
//
// Callers must not modify exported fields after the first call to
// [Transport.RoundTrip] or [Transport.Close].
type Transport struct {
	// URL is the target LDAP server URL (see [Dialer.Dial] for supported
	// schemes).
	URL string

	// Dialer optionally configures how new sessions are dialed. If nil, a
	// zero-value [Dialer] is used.
	Dialer *Dialer

	// OnConnect optionally initializes each new session (usually by calling
	// [ClientSession.SimpleBind] or [ClientSession.Bind]). If OnConnect returns
	// an error, the session is closed.
	OnConnect func(ctx context.Context, s *ClientSession) error

	// IdleTimeout is the maximum duration a managed session may remain idle
	// with no in-flight requests before it is closed. Zero uses a default
	// value. A negative value disables idle closing.
	IdleTimeout time.Duration

	mu        sync.Mutex
	closed    bool
	sess      *ClientSession
	inFlight  int
	idleTimer *time.Timer
	dialing   *transportDial
}

// RoundTrip implements [RoundTripper].
//
// [*BindRequest], [*UnbindRequest], [*AbandonRequest], and StartTLS
// [*ExtendedRequest] are rejected because they target or mutate a specific
// session. Use [Transport.OnConnect] to initialize sessions instead.
func (t *Transport) RoundTrip(ctx context.Context, req Request, controls ...Control) iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if req == nil {
			yield(Message{}, errors.New("ldap: nil request"))
			return
		}
		switch op := req.(type) {
		case *BindRequest:
			yield(Message{}, errors.New("ldap: BindRequest is not supported on Transport; use OnConnect or Dialer"))
			return
		case *UnbindRequest:
			yield(Message{}, errors.New("ldap: UnbindRequest is not supported on Transport; use Transport.Close"))
			return
		case *AbandonRequest:
			yield(Message{}, errors.New("ldap: AbandonRequest is not supported on Transport; cancel ctx or stop iterating"))
			return
		case *ExtendedRequest:
			if op.Name == OIDStartTLS {
				yield(Message{}, errors.New("ldap: StartTLS is not supported on Transport; use Dialer.StartTLS"))
				return
			}
		}

		sess, err := t.acquire(ctx)
		if err != nil {
			yield(Message{}, err)
			return
		}
		defer t.release(sess)

		for msg, err := range sess.RoundTrip(ctx, req, controls...) {
			if !yield(msg, err) {
				return
			}
		}
	}
}

// Close closes the managed session, cancels any in-flight dial, and causes
// future [Transport.RoundTrip] calls to fail with [ErrTransportClosed].
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	sess := t.sess
	t.sess = nil
	t.inFlight = 0
	t.updateIdleTimerLocked()
	dialing := t.dialing
	t.dialing = nil
	t.mu.Unlock()

	if dialing != nil {
		dialing.cancel()
	}
	if sess != nil {
		return sess.Close()
	}
	return nil
}

// acquire returns the live managed session with one reserved in-flight slot. If
// no live session exists, acquire dials a new session. Callers must pair a
// successful acquire with [Transport.release].
func (t *Transport) acquire(ctx context.Context) (*ClientSession, error) {
	var waited *transportDial
	for {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return nil, ErrTransportClosed
		}
		if err := ctx.Err(); err != nil {
			t.mu.Unlock()
			return nil, err
		}
		if t.sess != nil {
			if t.sess.Context().Err() == nil {
				sess := t.sess
				t.inFlight++
				t.updateIdleTimerLocked()
				t.mu.Unlock()
				return sess, nil
			}
			// Previous session already closed; drop it before dialing.
			t.sess = nil
			t.inFlight = 0
			t.updateIdleTimerLocked()
		}
		if waited != nil {
			// A dial we just waited on completed, but its session already died.
			t.mu.Unlock()
			if err := waited.sess.closeError(); err != nil {
				return nil, err
			}
			return nil, ErrSessionClosed
		}

		call := t.dialing
		if call == nil {
			dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
			call = &transportDial{
				ctx:     dialCtx,
				cancel:  cancel,
				done:    make(chan struct{}),
				waiters: 1,
			}
			t.dialing = call
			go t.runDial(call)
		} else {
			call.waiters++
		}
		t.mu.Unlock()

		select {
		case <-call.done:
			if call.err != nil {
				return nil, call.err
			}
			waited = call
		case <-ctx.Done():
			t.mu.Lock()
			call.waiters--
			if call.waiters == 0 && t.dialing == call {
				t.dialing = nil
				call.cancel()
			}
			t.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

// runDial establishes a new session for call, runs OnConnect, and publishes
// the result to waiting callers.
func (t *Transport) runDial(call *transportDial) {
	defer call.cancel()

	dialer := t.Dialer
	if dialer == nil {
		dialer = &Dialer{}
	}
	sess, err := dialer.Dial(call.ctx, t.URL)
	if err == nil && t.OnConnect != nil {
		if err = t.OnConnect(call.ctx, sess); err != nil {
			_ = sess.Close()
			sess = nil
		}
	}

	var discard *ClientSession
	t.mu.Lock()
	if t.dialing == call {
		t.dialing = nil
	}
	switch {
	case t.closed:
		discard = sess
		call.err = ErrTransportClosed
	case err != nil:
		call.err = err
	case call.waiters == 0:
		discard = sess
		// the context of the round trip expired before the dial completed
		call.err = call.ctx.Err()
	default:
		t.sess = sess
		t.inFlight = 0
		call.sess = sess
		t.updateIdleTimerLocked()
	}
	t.mu.Unlock()

	if discard != nil {
		_ = discard.Close()
	}
	close(call.done)
}

// release decrements the in-flight count for sess and updates the idle timer.
func (t *Transport) release(sess *ClientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sess != sess || t.inFlight == 0 {
		return
	}
	t.inFlight--
	t.updateIdleTimerLocked()
}

// updateIdleTimerLocked stops any existing idle timer and arms a new one if
// the managed session is currently idle. Caller must hold t.mu.
func (t *Transport) updateIdleTimerLocked() {
	if t.idleTimer != nil {
		t.idleTimer.Stop()
		t.idleTimer = nil
	}
	timeout := t.IdleTimeout
	if timeout == 0 {
		timeout = defaultTransportIdleTimeout
	}
	if timeout < 0 || t.closed || t.sess == nil || t.inFlight != 0 {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(timeout, func() {
		t.mu.Lock()
		if t.idleTimer != timer {
			t.mu.Unlock()
			return
		}
		sess := t.sess
		t.sess = nil
		t.idleTimer = nil
		t.mu.Unlock()
		_ = sess.Close()
	})
	t.idleTimer = timer
}
