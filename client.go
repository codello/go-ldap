package ldap

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"codello.dev/asn1/ber"
)

// Client-side errors returned by [Client] and [RoundTripper] implementations.
var (
	// ErrUnsupportedRequest indicates that a [RoundTripper] does not accept the
	// requested operation (usually session-management requests such as
	// [BindRequest], [UnbindRequest], [AbandonRequest], StartTLS, or Cancel).
	ErrUnsupportedRequest = errors.New("ldap: unsupported request")

	// ErrOperationClosed indicates that [Operation.Recv] was called after
	// [Operation.Close] has already closed the operation.
	ErrOperationClosed = errors.New("ldap: operation closed")
)

// Operation represents an active LDAP operation returned by
// [RoundTripper.RoundTrip]. Implementations must be safe for concurrent use by
// multiple goroutines.
type Operation interface {
	// Recv returns the next response message in wire order, or [io.EOF] after
	// the final response.
	//
	// Every received response message is returned with a nil error, regardless
	// of its [ResultCode]. A non-nil error other than [io.EOF] always indicates
	// a transport, codec, or state error.
	Recv() (m Message, err error)

	// Cancel sends a Cancel extended request (RFC 3909) and returns the cancel
	// [Operation]. ctx applies to the cancel operation. Callers must call
	// [Operation.Close] on the returned Operation.
	//
	// If the operation has already completed or been closed, Cancel returns an
	// [*Error] with [ResultTooLate]. Closing the returned cancel Operation does
	// not send an Abandon (RFC 3909).
	Cancel(ctx context.Context, controls ...Control) (Operation, error)

	// Close releases the operation and sends a best-effort Abandon if it is
	// still active. Calling Close more than once has no effect and returns nil.
	Close() error
}

// RoundTripper executes individual LDAP operations. Implementations must be
// safe for concurrent use by multiple goroutines.
//
// Implementations may reject requests they do not support (such as
// session-management requests) with [ErrUnsupportedRequest].
type RoundTripper interface {
	// RoundTrip sends req with controls and returns an [Operation] representing
	// the active request. ctx applies to the whole operation (all responses).
	// Callers must call [Operation.Close] on the returned Operation.
	//
	// RoundTrip should not modify req or controls. Callers should not modify
	// req or controls until the operation completes.
	RoundTrip(ctx context.Context, req RequestOp, controls ...Control) (Operation, error)
}

// RoundTripperFunc adapts an ordinary function to the [RoundTripper] interface.
type RoundTripperFunc func(ctx context.Context, req RequestOp, controls ...Control) (Operation, error)

// RoundTrip calls f(ctx, req, controls...).
func (f RoundTripperFunc) RoundTrip(ctx context.Context, req RequestOp, controls ...Control) (Operation, error) {
	return f(ctx, req, controls...)
}

// RequestOption configures a single client request.
type RequestOption struct {
	apply func(*requestConfig) error
}

// WithControls attaches controls to a client request.
func WithControls(controls ...ControlMarshaler) RequestOption {
	return RequestOption{
		apply: func(c *requestConfig) error {
			for _, m := range controls {
				if m == nil {
					return errors.New("ldap: nil control")
				}
				ctrl, err := m.MarshalControl()
				if err != nil {
					return err
				}
				c.controls = append(c.controls, ctrl)
			}
			return nil
		},
	}
}

// ResponseControls writes the controls attached to the final response into
// *dst. Controls are populated even when the server returns a non-success LDAP
// result ([*Error]).
func ResponseControls(dst *[]Control) RequestOption {
	return RequestOption{
		apply: func(c *requestConfig) error {
			c.respControls = dst
			return nil
		},
	}
}

// requestConfig holds options for a single client request.
type requestConfig struct {
	controls     []Control
	respControls *[]Control
}

// buildRequestConfig applies opts and returns the resolved requestConfig.
func buildRequestConfig(opts ...RequestOption) (requestConfig, error) {
	var rc requestConfig
	for _, opt := range opts {
		if opt.apply != nil {
			if err := opt.apply(&rc); err != nil {
				return requestConfig{}, err
			}
		}
	}
	return rc, nil
}

// controlsOperation wraps an [Operation] to capture final response controls.
type controlsOperation struct {
	Operation
	dst *[]Control
}

// Recv implements [Operation].
func (o *controlsOperation) Recv() (Message, error) {
	msg, err := o.Operation.Recv()
	if err == nil && isFinalResponse(msg.Op) {
		*o.dst = msg.Controls
	}
	return msg, err
}

// Client executes typed LDAP operations over a [RoundTripper].
type Client struct {
	// Transport executes individual LDAP requests. It must be non-nil.
	Transport RoundTripper
}

// Do sends req over [Client.Transport] with opts and returns the outstanding
// [Operation]. Callers must close the returned Operation.
func (c *Client) Do(ctx context.Context, req RequestOp, opts ...RequestOption) (Operation, error) {
	if req == nil {
		return nil, errors.New("ldap: nil request")
	}
	rc, err := buildRequestConfig(opts...)
	if err != nil {
		return nil, err
	}
	op, err := c.Transport.RoundTrip(ctx, req, rc.controls...)
	if err != nil {
		return nil, err
	}
	if rc.respControls != nil {
		return &controlsOperation{Operation: op, dst: rc.respControls}, nil
	}
	return op, nil
}

// Search sends req and returns the running [*Search]. Callers must close the
// returned [*Search].
func (c *Client) Search(ctx context.Context, req *SearchRequest, opts ...RequestOption) (*Search, error) {
	if req == nil {
		return nil, errors.New("ldap: nil search request")
	}
	op, err := c.Do(ctx, req, opts...)
	if err != nil {
		return nil, err
	}
	return &Search{op: op}, nil
}

// Compare sends a [CompareRequest] and reports whether the assertion matched
// ([ResultCompareTrue] returns true, [ResultCompareFalse] returns false). All
// other LDAP result codes return an [*Error].
func (c *Client) Compare(ctx context.Context, req *CompareRequest, opts ...RequestOption) (bool, error) {
	if req == nil {
		return false, errors.New("ldap: nil compare request")
	}
	resp, err := doSingle[*CompareResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return false, err
	}
	switch resp.Code {
	case ResultCompareTrue:
		return true, nil
	case ResultCompareFalse:
		return false, nil
	default:
		return false, &Error{Result: resp.Result}
	}
}

// Add sends an [AddRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Add(ctx context.Context, req *AddRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil add request")
	}
	resp, err := doSingle[*AddResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	return resp.err()
}

// Modify sends a [ModifyRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Modify(ctx context.Context, req *ModifyRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil modify request")
	}
	resp, err := doSingle[*ModifyResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	return resp.err()
}

// Del sends a [DelRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Del(ctx context.Context, req *DelRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil delete request")
	}
	resp, err := doSingle[*DelResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	return resp.err()
}

// ModifyDN sends a [ModifyDNRequest]. Non-success LDAP results return an
// [*Error].
func (c *Client) ModifyDN(ctx context.Context, req *ModifyDNRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil modify DN request")
	}
	resp, err := doSingle[*ModifyDNResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	return resp.err()
}

// Extended sends an extended request and decodes the response into *Resp via
// [ExtendedUnmarshaler]. Interpretation of the response is left to Resp's
// UnmarshalExtended implementation.
func (c *Client) Extended[Resp any, PResp interface {
	*Resp
	ExtendedUnmarshaler[ExtendedResponse]
}](ctx context.Context, req ExtendedMarshaler[ExtendedRequest], opts ...RequestOption) (*Resp, error) {
	if req == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	wireReq, err := req.MarshalExtended()
	if err != nil {
		return nil, err
	}
	if wireReq == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	raw, err := doSingle[*ExtendedResponse](c.Do(ctx, wireReq, opts...))
	if err != nil {
		return nil, err
	}
	return raw.Unmarshal[Resp, PResp]()
}

// Search streams results of an in-progress LDAP search operation. A Search may
// be consumed only once via [Search.Collect] or [Search.Entries]. Cancel and
// Close may be called concurrently with Entries or Collect.
type Search struct {
	op       Operation
	used     bool
	refs     []URI
	controls []Control
}

// Collect drains the search, closes it, and returns all [SearchResultEntry]
// values. If the search fails partway through (for example, with
// [ResultSizeLimitExceeded]), Collect returns the entries received so far
// alongside the error.
func (s *Search) Collect() ([]*SearchResultEntry, error) {
	var entries []*SearchResultEntry
	for entry, err := range s.Entries() {
		if err != nil {
			return entries, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Entries yields each [SearchResultEntry] and closes the search when the loop
// ends. Search references and final response controls are recorded in
// [Search.References] and [Search.Controls]. A non-success [SearchResultDone]
// yields an [*Error] and terminates the search.
func (s *Search) Entries() iter.Seq2[*SearchResultEntry, error] {
	return func(yield func(*SearchResultEntry, error) bool) {
		if s.used {
			yield(nil, errors.New("ldap: search already consumed"))
			return
		}
		s.used = true
		defer s.Close()

		for {
			msg, err := s.op.Recv()
			if errors.Is(err, io.EOF) {
				yield(nil, errors.New("ldap: incomplete search response"))
				return
			}
			if err != nil {
				yield(nil, err)
				return
			}
			switch op := msg.Op.(type) {
			case *SearchResultEntry:
				if !yield(op, nil) {
					return
				}
			case *SearchResultReference:
				s.refs = append(s.refs, op.URIs...)
			case *IntermediateResponse:
			case *SearchResultDone:
				s.controls = msg.Controls
				if op.Code != ResultSuccess {
					yield(nil, &Error{Result: op.Result})
				}
				return
			default:
				yield(nil, fmt.Errorf("ldap: unexpected search response %T", msg.Op))
				return
			}
		}
	}
}

// Cancel asks the server to cancel the search (RFC 3909) and waits for the
// cancel response. It returns nil on [ResultSuccess] or an [*Error] if the
// server refuses. The final response of the search is still delivered by
// [Search.Entries] or [Search.Collect].
func (s *Search) Cancel(ctx context.Context, opts ...RequestOption) error {
	rc, err := buildRequestConfig(opts...)
	if err != nil {
		return err
	}
	op, err := s.op.Cancel(ctx, rc.controls...)
	if err != nil {
		return err
	}
	if rc.respControls != nil {
		op = &controlsOperation{Operation: op, dst: rc.respControls}
	}
	resp, err := doSingle[*ExtendedResponse](op, nil)
	if err != nil {
		return err
	}
	return resp.err()
}

// Close closes the search and abandons it if it is still active. Calling Close
// more than once has no effect and returns nil.
func (s *Search) Close() error {
	return s.op.Close()
}

// References returns all referral URIs received in [SearchResultReference]
// messages during the search.
func (s *Search) References() []URI {
	return s.refs
}

// Controls returns the controls attached to the final [SearchResultDone]
// message.
func (s *Search) Controls() []Control {
	return s.controls
}

// doSingle reads a single response of type Resp from op, skipping any
// [IntermediateResponse] messages, and closes op.
func doSingle[Resp ResponseOp](op Operation, err error) (Resp, error) {
	var zero Resp
	if err != nil {
		return zero, err
	}
	defer op.Close()
	for {
		msg, err := op.Recv()
		if errors.Is(err, io.EOF) {
			return zero, errors.New("ldap: missing response")
		}
		if err != nil {
			return zero, err
		}
		if _, ok := msg.Op.(*IntermediateResponse); ok {
			continue
		}
		resp, ok := msg.Op.(Resp)
		if !ok {
			return zero, fmt.Errorf("ldap: unexpected response %T", msg.Op)
		}
		return resp, nil
	}
}

// ErrTransportClosed is returned by [Transport] methods after [Transport.Close]
// has been called.
var ErrTransportClosed = errors.New("ldap: transport closed")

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
	acquiring int
	idleTimer *time.Timer
	dialing   *transportDial
}

// RoundTrip implements [RoundTripper].
//
// [*BindRequest], [*UnbindRequest], [*AbandonRequest], StartTLS, and Cancel
// [*ExtendedRequest] are rejected with [ErrUnsupportedRequest] because they
// target or mutate a specific session. Use [Transport.OnConnect],
// [Dialer.StartTLS], [Operation.Cancel], [Operation.Close], and
// [Transport.Close] instead.
func (t *Transport) RoundTrip(ctx context.Context, req RequestOp, controls ...Control) (Operation, error) {
	if req == nil {
		return nil, errors.New("ldap: nil request")
	}
	switch op := req.(type) {
	case *BindRequest:
		return nil, fmt.Errorf("%w: BindRequest is not supported on Transport; use OnConnect or Dialer", ErrUnsupportedRequest)
	case *UnbindRequest:
		return nil, fmt.Errorf("%w: UnbindRequest is not supported on Transport; use Transport.Close", ErrUnsupportedRequest)
	case *AbandonRequest:
		return nil, fmt.Errorf("%w: AbandonRequest is not supported on Transport; use Operation.Close", ErrUnsupportedRequest)
	case *ExtendedRequest:
		switch op.Name {
		case OIDStartTLS:
			return nil, fmt.Errorf("%w: StartTLS is not supported on Transport; use Dialer.StartTLS", ErrUnsupportedRequest)
		case OIDCancel:
			return nil, fmt.Errorf("%w: Cancel is not supported on Transport; use Operation.Cancel", ErrUnsupportedRequest)
		}
	}

	sess, err := t.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer t.releaseAcquire(sess)
	return sess.RoundTrip(ctx, req, controls...)
}

// Close closes the managed session, cancels any in-flight dial, and causes
// future [Transport.RoundTrip] calls to fail with [ErrTransportClosed]. Calling
// Close more than once has no effect and returns nil.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	sess := t.sess
	t.sess = nil
	t.acquiring = 0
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

// acquire returns the live managed session or dials a new one if none exists.
// Callers must pair a successful acquire with [Transport.releaseAcquire] or
// [Transport.releaseAcquireLocked].
func (t *Transport) acquire(ctx context.Context) (*ClientSession, error) {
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
			t.acquiring++
			t.updateIdleTimerLocked()
			t.mu.Unlock()
			return sess, nil
		}
		// Previous session already closed; drop it before dialing.
		t.sess = nil
		t.acquiring = 0
		t.updateIdleTimerLocked()
	}

	call := t.dialing
	if call == nil {
		dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		call = &transportDial{
			ctx:    dialCtx,
			cancel: cancel,
			done:   make(chan struct{}),
		}
		t.dialing = call
		go t.runDial(call)
	}
	// we consider ourselves a waiter
	call.waiters++
	t.mu.Unlock()

	select {
	case <-call.done:
		return call.sess, call.err
	case <-ctx.Done():
		t.mu.Lock()
		if call.sess != nil {
			t.releaseAcquireLocked(call.sess)
		} else {
			call.waiters--
			if call.waiters == 0 && t.dialing == call {
				t.dialing = nil
				call.cancel()
			}
		}
		t.mu.Unlock()
		return nil, ctx.Err()
	}
}

// runDial establishes a new session for call, runs OnConnect, and publishes
// the result to waiting callers.
func (t *Transport) runDial(call *transportDial) {
	defer call.cancel()

	var dialer Dialer
	if t.Dialer != nil {
		dialer = *t.Dialer
	}
	userOnIdle := dialer.OnIdle
	dialer.OnIdle = func(sess *ClientSession) {
		t.onSessionIdle(sess)
		if userOnIdle != nil {
			userOnIdle(sess)
		}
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
		t.acquiring = call.waiters
		call.waiters = 0
		call.sess = sess
		t.updateIdleTimerLocked()
	}
	t.mu.Unlock()

	if discard != nil {
		_ = discard.Close()
	}
	close(call.done)
}

// releaseAcquire untracks sess in t, indicating that it has been passed on to
// a [ClientSession].
func (t *Transport) releaseAcquire(sess *ClientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseAcquireLocked(sess)
}

func (t *Transport) releaseAcquireLocked(sess *ClientSession) {
	if t.sess != sess || t.acquiring == 0 {
		return
	}
	t.acquiring--
	t.updateIdleTimerLocked()
}

// onSessionIdle notifies t that the active session has entered the idle state.
func (t *Transport) onSessionIdle(sess *ClientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sess != sess {
		return
	}
	t.updateIdleTimerLocked()
}

// updateIdleTimerLocked stops any existing idle timer and arms a new one if
// the managed session is currently idle. Caller must hold t.mu.
func (t *Transport) updateIdleTimerLocked() {
	if t.idleTimer != nil {
		t.idleTimer.Stop()
		t.idleTimer = nil
	}
	timeout := cmp.Or(t.IdleTimeout, defaultTransportIdleTimeout)
	if timeout < 0 || t.closed || t.sess == nil || t.acquiring != 0 || t.sess.Context().Err() != nil || !t.sess.IsIdle() {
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
		if t.acquiring != 0 || sess == nil || !sess.IsIdle() {
			t.idleTimer = nil
			t.mu.Unlock()
			return
		}
		t.sess = nil
		t.idleTimer = nil
		t.mu.Unlock()
		_ = sess.Close()
	})
	t.idleTimer = timer
}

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
		if strings.ContainsAny(rest, "?#") || (!strings.HasPrefix(rest, "/") && strings.Contains(rest, "/")) {
			return dialTarget{}, errors.New("ldap: invalid ldapi URL")
		}
		path, err := url.PathUnescape(rest)
		if err != nil {
			return dialTarget{}, fmt.Errorf("ldap: invalid ldapi URL: %w", err)
		}
		if !strings.HasPrefix(path, "/") {
			return dialTarget{}, errors.New("ldap: invalid ldapi URL")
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

const (
	maxMessageID               MessageID = 1<<31 - 1
	defaultAbandonWriteTimeout           = 500 * time.Millisecond
	defaultUnbindWriteTimeout            = 250 * time.Millisecond
)

// operation owns the response buffer of a single multiplexed request on a
// [ClientSession] and implements [Operation].
type operation struct {
	sess     *ClientSession
	id       MessageID
	ctx      context.Context //nolint:containedctx // Operation bounds Recv by the RoundTrip context.
	isCancel bool

	// Guarded by sess.mu.
	cond  contextCond
	queue []Message
	head  int
	err   error
}

// pushLocked appends msg to r's queue while the caller holds r.sess.mu.
func (r *operation) pushLocked(msg Message, final bool) {
	if r.err != nil {
		return
	}
	if final {
		r.err = io.EOF
	}
	if r.head > 0 && len(r.queue) == cap(r.queue) && r.head >= len(r.queue)/2 {
		n := copy(r.queue, r.queue[r.head:])
		clear(r.queue[n:])
		r.queue = r.queue[:n]
		r.head = 0
	}
	r.queue = append(r.queue, msg)
	r.cond.broadcast()
}

// Recv implements [Operation].
func (r *operation) Recv() (Message, error) {
	s := r.sess
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if r.err == ErrOperationClosed {
			return Message{}, ErrOperationClosed
		}
		if r.err != nil && r.head == len(r.queue) {
			return Message{}, r.err
		}
		if err := r.ctx.Err(); err != nil {
			return Message{}, err
		}
		if r.head < len(r.queue) {
			msg := r.queue[r.head]
			r.queue[r.head] = Message{}
			r.head++
			if r.head == len(r.queue) {
				r.queue = r.queue[:0]
				r.head = 0
			}
			return msg, nil
		}
		if err := s.closeError(); err != nil {
			return Message{}, err
		}
		_ = r.cond.waitContext(r.ctx, s.ctx)
	}
}

// Cancel implements [Operation].
func (r *operation) Cancel(ctx context.Context, controls ...Control) (Operation, error) {
	return r.sess.cancel(ctx, r, controls)
}

// Close implements [Operation].
func (r *operation) Close() error {
	s := r.sess
	s.mu.Lock()
	r.err = ErrOperationClosed
	r.queue = nil
	r.head = 0
	r.cond.broadcast()
	s.mu.Unlock()

	s.abandon(r)
	return nil
}

// inflightOperation tracks an in-flight [operation] on a [ClientSession].
type inflightOperation struct {
	op        *operation
	cleanup   func() bool // optional teardown run when removed from inflight
	pauseRead bool        // pauses readLoop after delivering a response
}

type exclusiveState uint8

const (
	exclusiveNone exclusiveState = iota
	exclusiveActive
	exclusivePaused
)

// ClientSessionConfig configures a [ClientSession]. The zero value uses default
// settings.
type ClientSessionConfig struct {
	// MaxMessageSize is the maximum contents length of an incoming message in
	// bytes, excluding its outer TLV header. A zero or negative value disables
	// the limit.
	MaxMessageSize int

	// OnNotification optionally handles unsolicited notifications (message ID
	// 0) other than Notice of Disconnection. It may be called concurrently on
	// its own goroutine.
	OnNotification func(resp *ExtendedResponse, controls []Control)

	// OnIdle optionally runs when the session has no remaining active
	// operations. It may be called on its own goroutine.
	OnIdle func(s *ClientSession)
}

// ClientSession is a single multiplexed LDAP v3 session over a [net.Conn].
// ClientSession implements [RoundTripper] and is safe for concurrent use by
// multiple goroutines.
type ClientSession struct {
	localAddr      net.Addr
	remoteAddr     net.Addr
	onNotification func(resp *ExtendedResponse, controls []Control)
	onIdle         func(s *ClientSession)
	ctx            context.Context //nolint:containedctx // ClientSession owns its lifecycle context.
	cancelCtx      context.CancelCauseFunc

	// Lock ordering: writeMu -> mu.
	writeMu contextLock // guards writes and upgrades
	conn    Conn        // writes guarded by writeMu

	mu        sync.Mutex
	cond      contextCond
	tlsState  *tls.ConnectionState
	nextID    MessageID
	inflight  map[MessageID]inflightOperation
	exclusive exclusiveState
}

// NewClientSession initializes a [ClientSession] over conn. If conn implements
// HandshakeContext(context.Context) error, NewClientSession completes the
// handshake under ctx before returning. On error, NewClientSession closes conn.
// A nil cfg uses default settings. NewClientSession panics if conn is nil.
func NewClientSession(ctx context.Context, conn net.Conn, cfg *ClientSessionConfig) (*ClientSession, error) {
	if conn == nil {
		panic("ldap: nil connection")
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if hc, ok := conn.(interface {
		HandshakeContext(ctx context.Context) error
	}); ok {
		if err := hc.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}

	var tlsState *tls.ConnectionState
	if tc, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		if cs := tc.ConnectionState(); cs.HandshakeComplete {
			tlsState = &cs
		}
	}

	sctx, cancel := context.WithCancelCause(context.Background())
	s := &ClientSession{
		localAddr:  conn.LocalAddr(),
		remoteAddr: conn.RemoteAddr(),
		ctx:        sctx,
		cancelCtx:  cancel,
		writeMu:    newContextLock(),
		tlsState:   tlsState,
		nextID:     1,
		inflight:   make(map[MessageID]inflightOperation),
	}
	s.cond = contextCond{L: &s.mu}
	s.conn.reset(conn)
	if cfg != nil {
		s.conn.MaxMessageSize = cfg.MaxMessageSize
		s.onNotification = cfg.OnNotification
		s.onIdle = cfg.OnIdle
	}
	go s.readLoop()
	return s, nil
}

// LocalAddr returns the local network address of the session.
func (s *ClientSession) LocalAddr() net.Addr {
	return s.localAddr
}

// RemoteAddr returns the remote network address of the session.
func (s *ClientSession) RemoteAddr() net.Addr {
	return s.remoteAddr
}

// TLSConnectionState returns the active TLS connection state of the session.
// It returns false if TLS is not active.
func (s *ClientSession) TLSConnectionState() (tls.ConnectionState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsState == nil {
		return tls.ConnectionState{}, false
	}
	return *s.tlsState, true
}

// Context returns the lifecycle context of the session. It is canceled when the
// session closes or disconnects, with the disconnect error as its cause.
func (s *ClientSession) Context() context.Context {
	return s.ctx
}

// IsIdle reports whether s currently has no active operations.
func (s *ClientSession) IsIdle() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.inflight) == 0 && s.exclusive == exclusiveNone
}

// readLoop reads LDAP messages from s.conn and dispatches them to in-flight
// operations or unsolicited notification handling.
func (s *ClientSession) readLoop() {
	defer func() {
		// drain remaining in-flight operations on session close
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, req := range s.inflight {
			s.releaseOperationLocked(req.op)
		}
	}()

	for {
		msg, err := s.conn.ReadMessage()
		if err != nil {
			if errors.Is(err, io.EOF) {
				_ = s.terminate(io.ErrUnexpectedEOF)
			} else {
				_ = s.terminate(err)
			}
			return
		}

		if msg.ID == 0 {
			extResp, ok := msg.Op.(*ExtendedResponse)
			if !ok {
				_ = s.terminate(fmt.Errorf("ldap: unexpected unsolicited message %T", msg.Op))
				return
			}
			if extResp.Name == OIDNoticeOfDisconnection {
				_ = s.terminate(&Error{Result: extResp.Result})
				return
			}
			if s.onNotification != nil {
				go s.onNotification(extResp, msg.Controls)
			}
			continue
		}

		s.mu.Lock()
		req := s.inflight[msg.ID]
		if req.op == nil {
			s.mu.Unlock()
			continue
		}
		final := isFinalResponse(msg.Op)
		req.op.pushLocked(msg, final)
		if final {
			s.releaseOperationLocked(req.op)
		}
		if req.pauseRead {
			s.exclusive = exclusivePaused
			for s.exclusive == exclusivePaused {
				s.cond.wait()
			}
		}
		s.mu.Unlock()
	}
}

// terminate marks s closed with err as its final error state (if not already
// closed). terminate cancels its context, closes the underlying connection,
// and returns the recorded close error.
func (s *ClientSession) terminate(err error) error {
	s.mu.Lock()
	if existing := s.closeError(); existing != nil {
		s.mu.Unlock()
		return existing
	}
	s.cancelCtx(err)
	rc := s.conn.NetConn()
	s.mu.Unlock()

	// Close below *tls.Conn to avoid tls.Conn.Close's 5s close_notify wait.
	if tc, ok := rc.(*tls.Conn); ok {
		rc = tc.NetConn()
	}
	_ = rc.Close()
	return err
}

// closeError returns the session's close cause, or nil while open.
func (s *ClientSession) closeError() error {
	return context.Cause(s.ctx)
}

// Close sends a best-effort [UnbindRequest] to the server, closes the
// underlying connection, and cancels the session context with
// [ErrSessionClosed]. In-flight requests fail with [ErrSessionClosed]. Calling
// Close more than once has no effect and returns nil.
func (s *ClientSession) Close() error {
	s.mu.Lock()
	select {
	case <-s.ctx.Done():
		s.mu.Unlock()
		return nil
	default:
	}
	s.cancelCtx(ErrSessionClosed)
	rc := s.conn.NetConn()
	id, idErr := s.allocIDLocked()
	s.mu.Unlock()

	graceful := false
	if idErr == nil && s.writeMu.tryLock() {
		_ = rc.SetWriteDeadline(time.Now().Add(defaultUnbindWriteTimeout))
		if err := s.conn.WriteMessage(Message{ID: id, Op: &UnbindRequest{}}); err == nil {
			graceful = true
		}
		_ = rc.SetWriteDeadline(time.Time{})
		s.writeMu.unlock()
	}

	if !graceful {
		// Close below *tls.Conn to avoid tls.Conn.Close's 5s close_notify wait.
		if tc, ok := rc.(*tls.Conn); ok {
			rc = tc.NetConn()
		}
	}
	return rc.Close()
}

// allocOperationLocked creates a new in-flight operation. Callers must hold
// s.mu. The returned operation must be released with releaseOperationLocked
// when all of its responses have been received.
func (s *ClientSession) allocOperationLocked(ctx context.Context) (*operation, error) {
	if err := s.closeError(); err != nil {
		return nil, err
	}
	id, err := s.allocIDLocked()
	if err != nil {
		return nil, err
	}
	op := &operation{
		sess: s,
		id:   id,
		ctx:  ctx,
		cond: contextCond{L: &s.mu},
	}
	s.inflight[id] = inflightOperation{op: op}
	return op, nil
}

// releaseOperationLocked removes op from s.inflight, runs its cleanup hook, and
// notifies waiters if no in-flight operations remain. Callers must hold s.mu.
func (s *ClientSession) releaseOperationLocked(op *operation) {
	req := s.inflight[op.id]
	if req.op != op {
		return
	}
	delete(s.inflight, op.id)
	if req.cleanup != nil {
		req.cleanup()
	}
	if len(s.inflight) == 0 {
		s.cond.broadcast()
		if s.exclusive == exclusiveNone && s.onIdle != nil {
			go s.onIdle(s)
		}
	}
}

// allocIDLocked allocates the next unused message ID in [1, maxMessageID].
// Callers must hold s.mu.
func (s *ClientSession) allocIDLocked() (MessageID, error) {
	if len(s.inflight) >= int(maxMessageID) {
		return 0, errors.New("ldap: message ID space exhausted")
	}
	for {
		id := s.nextID
		if s.nextID == maxMessageID {
			s.nextID = 1
		} else {
			s.nextID++
		}
		if _, used := s.inflight[id]; !used {
			return id, nil
		}
	}
}

// RoundTrip implements [RoundTripper].
//
// The following requests are not supported:
//   - [*BindRequest]: Use [ClientSession.Bind] instead.
//   - [*AbandonRequest]: Use [Operation.Close] instead.
//   - Cancel [*ExtendedRequest]: Use [Operation.Cancel] instead.
//   - [*UnbindRequest]: Use [ClientSession.Close] instead.
//   - StartTLS [*ExtendedRequest]: Use [ClientSession.StartTLS] instead.
func (s *ClientSession) RoundTrip(ctx context.Context, req RequestOp, controls ...Control) (Operation, error) {
	if req == nil {
		return nil, errors.New("ldap: nil request")
	}
	switch op := req.(type) {
	case *BindRequest:
		return nil, fmt.Errorf("%w: BindRequest is not supported on ClientSession; use ClientSession.Bind", ErrUnsupportedRequest)
	case *UnbindRequest:
		return nil, fmt.Errorf("%w: UnbindRequest is not supported on ClientSession; use ClientSession.Close", ErrUnsupportedRequest)
	case *AbandonRequest:
		return nil, fmt.Errorf("%w: AbandonRequest is not supported on ClientSession; use Operation.Close", ErrUnsupportedRequest)
	case *ExtendedRequest:
		switch op.Name {
		case OIDStartTLS:
			return nil, fmt.Errorf("%w: StartTLS is not supported on ClientSession; use ClientSession.StartTLS", ErrUnsupportedRequest)
		case OIDCancel:
			return nil, fmt.Errorf("%w: Cancel is not supported on ClientSession; use Operation.Cancel", ErrUnsupportedRequest)
		}
	}

	s.mu.Lock()
	if err := s.waitExclusiveDoneLocked(ctx); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	op, err := s.allocOperationLocked(ctx)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if err := s.writeMessage(ctx, Message{
		ID:       op.id,
		Op:       req,
		Controls: controls,
	}); err != nil {
		s.mu.Lock()
		s.releaseOperationLocked(op)
		s.mu.Unlock()
		return nil, err
	}
	if ctx.Done() != nil {
		s.mu.Lock()
		if req := s.inflight[op.id]; req.op == op {
			// Automatically abandon if ctx expires before the final response
			// arrives.
			req.cleanup = context.AfterFunc(ctx, func() { s.abandon(op) }) //nolint:contextcheck // Abandon runs after ctx is canceled, bounded by the session context.
			s.inflight[op.id] = req
		}
		s.mu.Unlock()
	}
	return op, nil
}

// roundTripExclusive writes req and blocks until it has received the matching
// response. The caller must hold exclusive session access.
//
// If pauseRead is true, readLoop pauses after delivering the response until
// unlockExclusive runs. If ctx expires after req is written, roundTripExclusive
// closes the session.
func (s *ClientSession) roundTripExclusive(ctx context.Context, req RequestOp, controls []Control, pauseRead bool) (Message, error) {
	s.mu.Lock()
	op, err := s.allocOperationLocked(ctx)
	if err != nil {
		s.mu.Unlock()
		return Message{}, err
	}
	if pauseRead {
		s.inflight[op.id] = inflightOperation{op: op, pauseRead: true}
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.releaseOperationLocked(op)
		s.mu.Unlock()
	}()

	if err := s.writeMessage(ctx, Message{
		ID:       op.id,
		Op:       req,
		Controls: controls,
	}); err != nil {
		return Message{}, err
	}

	msg, err := op.Recv()
	if err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: operation interrupted"))
		}
		return Message{}, err
	}
	return msg, nil
}

// abandon unregisters r from s.inflight and sends a best-effort Abandon if r is
// still active.
func (s *ClientSession) abandon(r *operation) {
	s.mu.Lock()
	if r.isCancel || s.inflight[r.id].op != r {
		// Cancel operations cannot be abandoned (RFC 3909)
		s.mu.Unlock()
		return
	}
	// Keep the Abandon operation in s.inflight while writing so a waiting Bind
	// or StartTLS cannot write ahead of it.
	abandonOp, err := s.allocOperationLocked(s.ctx)
	if err != nil {
		s.releaseOperationLocked(r)
		s.mu.Unlock()
		return
	}
	s.releaseOperationLocked(r)
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(s.ctx, defaultAbandonWriteTimeout)
	defer cancel()
	_ = s.writeMessage(ctx, Message{
		ID: abandonOp.id,
		Op: &AbandonRequest{MessageID: r.id},
	})

	s.mu.Lock()
	s.releaseOperationLocked(abandonOp)
	s.mu.Unlock()
}

// cancel sends a Cancel extended request (RFC 3909) for target and returns the
// cancel operation.
func (s *ClientSession) cancel(ctx context.Context, target *operation, controls []Control) (Operation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if target.isCancel {
		// Cancel operations cannot be canceled (RFC 3909)
		return nil, &Error{Code: ResultCannotCancel}
	}

	val, err := ber.Marshal(struct{ CancelID MessageID }{target.id}, EncodingOptions)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.inflight[target.id].op != target {
		s.mu.Unlock()
		return nil, &Error{Code: ResultTooLate}
	}
	cancelOp, err := s.allocOperationLocked(ctx)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	cancelOp.isCancel = true
	s.mu.Unlock()

	if err := s.writeMessage(ctx, Message{
		ID:       cancelOp.id,
		Op:       &ExtendedRequest{Name: OIDCancel, Value: val},
		Controls: controls,
	}); err != nil {
		s.mu.Lock()
		s.releaseOperationLocked(cancelOp)
		s.mu.Unlock()
		return nil, err
	}
	return cancelOp, nil
}

// lockExclusive acquires the exclusive session lock and waits for all in-flight
// operations to finish. Callers must call unlockExclusive when done.
func (s *ClientSession) lockExclusive(ctx context.Context) error {
	s.mu.Lock()
	if err := s.waitExclusiveDoneLocked(ctx); err != nil {
		s.mu.Unlock()
		return err
	}
	s.exclusive = exclusiveActive
	var err error
	for len(s.inflight) > 0 && s.ctx.Err() == nil {
		if err = s.cond.waitContext(ctx, s.ctx); err != nil {
			break
		}
	}
	if err := cmp.Or(err, s.closeError(), ctx.Err()); err != nil {
		s.exclusive = exclusiveNone
		s.cond.broadcast()
		if len(s.inflight) == 0 && s.onIdle != nil {
			go s.onIdle(s)
		}
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	return nil
}

// unlockExclusive releases the exclusive session lock and notifies onIdle if
// the session became idle.
func (s *ClientSession) unlockExclusive() {
	s.mu.Lock()
	s.exclusive = exclusiveNone
	s.cond.broadcast()
	if len(s.inflight) == 0 && s.onIdle != nil {
		go s.onIdle(s)
	}
	s.mu.Unlock()
}

// waitExclusiveDoneLocked waits until no exclusive operation is draining or
// active. Callers must hold s.mu on entry and still hold it on return.
func (s *ClientSession) waitExclusiveDoneLocked(ctx context.Context) error {
	for s.exclusive != exclusiveNone && s.ctx.Err() == nil {
		if err := s.cond.waitContext(ctx, s.ctx); err != nil {
			return err
		}
	}
	return cmp.Or(s.closeError(), ctx.Err())
}

// writeMessage writes msg under the write lock, honoring ctx while waiting for
// the lock and while writing to the connection.
//
// If writing fails after bytes may have been sent to the connection,
// writeMessage closes the session and returns the effective error. An
// [*EncodeError] or a context cancellation before writing starts leaves the
// session open.
func (s *ClientSession) writeMessage(ctx context.Context, msg Message) error {
	if err := s.writeMu.lock(ctx, s.ctx); err != nil {
		return err
	}
	defer s.writeMu.unlock()

	rc := s.conn.NetConn()

	afterDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = rc.SetWriteDeadline(aLongTimeAgo)
		close(afterDone)
	})

	err := s.conn.WriteMessage(msg)

	interrupted := !stop()
	if interrupted {
		<-afterDone
		_ = rc.SetWriteDeadline(time.Time{})
	}

	if err == nil {
		return nil
	}
	if _, isEnc := errors.AsType[*EncodeError](err); isEnc {
		return err
	}
	if interrupted {
		_ = s.terminate(errors.New("ldap: write interrupted"))
		return ctx.Err()
	}
	return s.terminate(err)
}

// SimpleBind performs simple authentication with dn and password using LDAP
// version 3 (RFC 4511, section 4.2). An empty dn and empty password performs an
// anonymous bind. See [Bind] for details.
//
// A non-empty dn with an empty password returns an error without sending a
// request. Use [ClientSession.Bind] directly for an unauthenticated bind (RFC
// 4513, section 5.1.2).
func (s *ClientSession) SimpleBind(ctx context.Context, dn string, password []byte, opts ...RequestOption) error {
	if dn != "" && len(password) == 0 {
		return errors.New("ldap: empty password with non-empty bind DN")
	}
	resp, err := s.Bind(ctx, &BindRequest{
		Version:        3,
		Name:           dn,
		Authentication: &SimpleAuth{Password: password},
	}, opts...)
	if err != nil {
		return err
	}
	return resp.err()
}

// Bind sends a [BindRequest] (defaulting Version to 3) and returns the
// [BindResponse]. Both [ResultSuccess] and [ResultSASLBindInProgress] return a
// nil error. Other LDAP result codes return an [*Error].
//
// Bind waits for all in-flight operations to complete and blocks new operations
// until it finishes.
func (s *ClientSession) Bind(ctx context.Context, req *BindRequest, opts ...RequestOption) (*BindResponse, error) {
	return s.bind(ctx, req, nil, opts...)
}

// BindAndUpgrade sends req like [ClientSession.Bind] and upgrades the
// underlying connection with upgrade on a [ResultSuccess]. The ClientSession
// blocks new operations until upgrade returns.
//
// upgrade is called with the session's current [net.Conn], which may already
// wrap an earlier security layer. RFC 4513 section 5.2.1.4 requires a
// subsequent SASL security layer to replace any earlier SASL layer rather than
// stacking on it, so upgrade must unwrap an earlier SASL wrapper itself if
// needed.
//
// Returning (nil, nil) from upgrade leaves the connection unchanged. If
// upgrade returns an error, or if ctx expires after the server sends
// [ResultSuccess], BindAndUpgrade closes the session and returns the error.
//
// Both [ResultSuccess] and [ResultSASLBindInProgress] return a nil error. Other
// LDAP result codes return an [*Error]. upgrade is only called on
// [ResultSuccess].
func (s *ClientSession) BindAndUpgrade(
	ctx context.Context,
	req *BindRequest,
	upgrade func(net.Conn, *BindResponse) (net.Conn, error),
	opts ...RequestOption,
) (*BindResponse, error) {
	if upgrade == nil {
		panic("ldap: nil upgrade function")
	}
	return s.bind(ctx, req, upgrade, opts...)
}

// bind executes a [BindRequest] exclusively. If upgrade is non-nil, incoming
// reads are paused and on a [ResultSuccess] upgrade is called to replace the
// session's connection.
func (s *ClientSession) bind(
	ctx context.Context,
	req *BindRequest,
	upgrade func(net.Conn, *BindResponse) (net.Conn, error),
	opts ...RequestOption,
) (*BindResponse, error) {
	if req == nil {
		return nil, errors.New("ldap: nil bind request")
	}
	rc, err := buildRequestConfig(opts...)
	if err != nil {
		return nil, err
	}
	bindReq := *req
	bindReq.Version = cmp.Or(bindReq.Version, 3)

	if err := s.lockExclusive(ctx); err != nil {
		return nil, err
	}
	defer s.unlockExclusive()

	msg, err := s.roundTripExclusive(ctx, &bindReq, rc.controls, upgrade != nil)
	if err != nil {
		return nil, err
	}
	resp, ok := msg.Op.(*BindResponse)
	if !ok {
		return nil, s.terminate(fmt.Errorf("ldap: unexpected Bind response %T", msg.Op))
	}
	if rc.respControls != nil {
		*rc.respControls = msg.Controls
	}
	if resp.Code != ResultSuccess && resp.Code != ResultSASLBindInProgress {
		return nil, &Error{Result: resp.Result}
	}
	if upgrade == nil || resp.Code != ResultSuccess {
		return resp, nil
	}

	if err := s.writeMu.lock(ctx, s.ctx); err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: bind upgrade interrupted"))
			return nil, ctx.Err()
		}
		return nil, s.terminate(err)
	}
	defer s.writeMu.unlock()

	upgradePanicked := true
	defer func() {
		if upgradePanicked {
			_ = s.terminate(errors.New("ldap: bind upgrade panicked"))
		}
	}()
	upgraded, err := upgrade(s.conn.NetConn(), resp)
	upgradePanicked = false
	if err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: bind upgrade failed"))
		} else {
			_ = s.terminate(err)
		}
		return nil, err
	}
	if upgraded != nil {
		if err := s.replaceConn(ctx, upgraded); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// StartTLS negotiates a TLS layer on the session using the StartTLS extended
// operation (RFC 4511, section 4.14). It waits for all in-flight operations to
// complete and blocks new operations until the TLS handshake finishes.
//
// cfg must be non-nil and set ServerName or InsecureSkipVerify. If the server
// rejects StartTLS with a non-success LDAP result, StartTLS returns an [*Error]
// and leaves the session open in cleartext. If the TLS handshake fails or ctx
// expires after the request is sent, StartTLS closes the session.
func (s *ClientSession) StartTLS(ctx context.Context, cfg *tls.Config, opts ...RequestOption) error {
	if cfg == nil || (cfg.ServerName == "" && !cfg.InsecureSkipVerify) {
		return errors.New("ldap: StartTLS requires TLSConfig with ServerName or InsecureSkipVerify")
	}
	rc, err := buildRequestConfig(opts...)
	if err != nil {
		return err
	}

	if err := s.lockExclusive(ctx); err != nil {
		return err
	}
	defer s.unlockExclusive()

	s.mu.Lock()
	if s.tlsState != nil {
		s.mu.Unlock()
		return errors.New("ldap: TLS already active")
	}
	s.mu.Unlock()

	msg, err := s.roundTripExclusive(ctx, &ExtendedRequest{Name: OIDStartTLS}, rc.controls, true)
	if err != nil {
		return err
	}

	extResp, ok := msg.Op.(*ExtendedResponse)
	if !ok {
		return s.terminate(fmt.Errorf("ldap: unexpected StartTLS response %T", msg.Op))
	}
	if rc.respControls != nil {
		*rc.respControls = msg.Controls
	}
	if err := extResp.err(); err != nil {
		// Server refused StartTLS; cleartext session remains usable.
		return err
	}

	if err := s.writeMu.lock(ctx, s.ctx); err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: StartTLS interrupted"))
			return ctx.Err()
		}
		return s.terminate(err)
	}
	defer s.writeMu.unlock()

	return s.replaceConn(ctx, tls.Client(s.conn.NetConn(), cfg))
}

// replaceConn installs c as the session's underlying connection, completing
// any incomplete TLS handshake under ctx and updating the TLS state. Callers
// must hold s.writeMu while the readLoop is paused.
func (s *ClientSession) replaceConn(ctx context.Context, c net.Conn) error {
	cs, hasCS := c.(interface{ ConnectionState() tls.ConnectionState })
	alreadyHandshaken := hasCS && cs.ConnectionState().HandshakeComplete
	if hc, ok := c.(interface {
		HandshakeContext(ctx context.Context) error
	}); ok && !alreadyHandshaken {
		if err := hc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			if ctx.Err() != nil {
				_ = s.terminate(errors.New("ldap: handshake interrupted"))
				return err
			}
			return s.terminate(err)
		}
	}

	var tlsState *tls.ConnectionState
	if hasCS {
		if st := cs.ConnectionState(); st.HandshakeComplete {
			tlsState = &st
		}
	}

	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		_ = c.Close()
		return err
	}
	s.conn.reset(c)
	if tlsState != nil {
		s.tlsState = tlsState
	}
	s.mu.Unlock()
	return nil
}
