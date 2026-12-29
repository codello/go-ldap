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
)

// RoundTripper is an interface representing the ability to execute a single
// LDAP request and stream its response messages in wire order.
//
// Implementations must be safe for concurrent use by multiple goroutines.
type RoundTripper interface {
	// RoundTrip executes req and returns a single-use iterator over the
	// response messages in wire order. Work should start lazily when the
	// iterator is consumed, and stopping iteration early abandons the request
	// if possible.
	//
	// RoundTrip should not interpret LDAP result codes. In particular,
	// RoundTrip must yield every received response message with a nil error,
	// regardless of its [ResultCode]. A non-nil error should be reserved for
	// failure to send the request or receive a response (such as transport,
	// codec, session, or context errors). No further messages are yielded after
	// an error or after the final response.
	//
	// RoundTrip should not modify req or controls. Callers should not modify
	// req or controls until iteration completes.
	RoundTrip(ctx context.Context, req Request, controls ...Control) iter.Seq2[Message, error]
}

// RoundTripperFunc adapts an ordinary function to the [RoundTripper] interface.
type RoundTripperFunc func(ctx context.Context, req Request, controls ...Control) iter.Seq2[Message, error]

// RoundTrip calls f(ctx, req, controls...).
func (f RoundTripperFunc) RoundTrip(ctx context.Context, req Request, controls ...Control) iter.Seq2[Message, error] {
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

// Client executes typed LDAP operations over a [RoundTripper].
type Client struct {
	// Transport executes individual LDAP requests. It must be non-nil.
	Transport RoundTripper
}

// Do sends req over [Client.Transport] with opts and yields its response
// messages in wire order, following the [RoundTripper] contract.
func (c *Client) Do(ctx context.Context, req Request, opts ...RequestOption) iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if c == nil || c.Transport == nil {
			yield(Message{}, errors.New("ldap: nil transport"))
			return
		}
		if req == nil {
			yield(Message{}, errors.New("ldap: nil request"))
			return
		}
		rc, err := buildRequestConfig(opts...)
		if err != nil {
			yield(Message{}, err)
			return
		}
		for msg, err := range c.Transport.RoundTrip(ctx, req, rc.controls...) {
			if err != nil {
				yield(Message{}, err)
				return
			}
			if rc.respControls != nil && isFinalResponse(msg.Op) {
				*rc.respControls = msg.Controls
			}
			if !yield(msg, nil) {
				return
			}
		}
	}
}

// Search prepares a lazy search operation for req. No request is sent until
// [Search.Collect], [Search.Entries], or [Search.Messages] is called.
func (c *Client) Search(ctx context.Context, req *SearchRequest, opts ...RequestOption) *Search {
	if req == nil {
		return &Search{initErr: errors.New("ldap: nil search request")}
	}
	return &Search{seq: c.Do(ctx, req, opts...)}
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
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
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
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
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
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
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
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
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

// Search executes and streams an LDAP search operation. Each Search may be
// consumed once via [Search.Collect], [Search.Entries], or [Search.Messages].
type Search struct {
	seq     iter.Seq2[Message, error]
	initErr error

	used     bool
	refs     []URI
	controls []Control
}

// Collect runs the search and collects all [SearchResultEntry] values. If the
// search fails partway through (for example, with [ResultSizeLimitExceeded]),
// Collect returns the entries received so far alongside the error.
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

// Entries runs the search and yields each [SearchResultEntry]. Search
// references and final response controls are recorded in [Search.References]
// and [Search.Controls]. A non-success [SearchResultDone] yields an [*Error]
// and terminates the search. Breaking out of the loop abandons the search.
func (s *Search) Entries() iter.Seq2[*SearchResultEntry, error] {
	return func(yield func(*SearchResultEntry, error) bool) {
		for msg, err := range s.Messages() {
			if err != nil {
				yield(nil, err)
				return
			}
			switch op := msg.Op.(type) {
			case *SearchResultEntry:
				if !yield(op, nil) {
					return
				}
			case *SearchResultReference, *IntermediateResponse:
			case *SearchResultDone:
				if op.Code != ResultSuccess {
					yield(nil, &Error{Result: op.Result})
				}
				return
			default:
				yield(nil, fmt.Errorf("ldap: unexpected search response %T", msg.Op))
				return
			}
		}
		yield(nil, errors.New("ldap: incomplete search response"))
	}
}

// Messages runs the search and yields every incoming [Message] in wire order.
// Breaking out of the loop abandons the search.
func (s *Search) Messages() iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if s.used {
			yield(Message{}, errors.New("ldap: search already consumed"))
			return
		}
		s.used = true
		if s.initErr != nil {
			yield(Message{}, s.initErr)
			return
		}
		for msg, err := range s.seq {
			if err != nil {
				yield(Message{}, err)
				return
			}
			switch op := msg.Op.(type) {
			case *SearchResultReference:
				s.refs = append(s.refs, op.URIs...)
			case *SearchResultDone:
				s.controls = msg.Controls
			}
			if !yield(msg, nil) {
				return
			}
		}
	}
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

// doSingle reads a single response from seq and asserts it to Resp. Any
// [IntermediateResponse] messages are skipped.
func doSingle[Resp Response](seq iter.Seq2[Message, error]) (Resp, error) {
	var zero Resp
	for msg, err := range seq {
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
	return zero, errors.New("ldap: missing response")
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
	inFlight  int
	idleTimer *time.Timer
	dialing   *transportDial
}

// RoundTrip implements [RoundTripper].
//
// [*BindRequest], [*UnbindRequest], [*AbandonRequest], StartTLS, and Cancel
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
			switch op.Name {
			case OIDStartTLS:
				yield(Message{}, errors.New("ldap: StartTLS is not supported on Transport; use Dialer.StartTLS"))
				return
			case OIDCancel:
				yield(Message{}, errors.New("ldap: Cancel is not supported on Transport; cancel ctx or stop iterating"))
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
			t.releaseLocked(call.sess)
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
		t.inFlight = call.waiters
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

// release decrements the in-flight count for sess and updates the idle timer.
func (t *Transport) release(sess *ClientSession) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.releaseLocked(sess)
}

func (t *Transport) releaseLocked(sess *ClientSession) {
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

// clientRequest owns the lifecycle and response buffer of a single in-flight
// request on a [ClientSession].
type clientRequest struct {
	sess      *ClientSession
	id        MessageID
	isBind    bool
	completed bool

	mu     sync.Mutex
	queue  []Message
	head   int
	closed bool
	done   bool
	notify chan struct{}

	// If non-nil, push blocks after the final response until close closes resume.
	resume chan struct{}
}

// push appends msg to the request queue. If r was configured to block on
// completion and msg is the final response, push waits until close is called or
// the session closes. It returns false if the session closed while waiting.
func (r *clientRequest) push(msg Message) bool {
	final := isFinalResponse(msg.Op)
	r.mu.Lock()
	if r.done || r.closed {
		r.mu.Unlock()
		return true
	}
	if r.head > 0 && len(r.queue) == cap(r.queue) && r.head >= len(r.queue)/2 {
		n := copy(r.queue, r.queue[r.head:])
		clear(r.queue[n:])
		r.queue = r.queue[:n]
		r.head = 0
	}
	r.queue = append(r.queue, msg)
	if final {
		r.closed = true
	}
	r.mu.Unlock()

	select {
	case r.notify <- struct{}{}:
	default:
	}

	if final && r.resume != nil {
		select {
		case <-r.resume:
			return true
		case <-r.sess.ctx.Done():
			return false
		}
	}
	return true
}

// pull returns the next buffered message and reports whether it is the final
// message. If no message is available, pull waits until one arrives or ctx or
// the session closes. If the session closes, queued messages are returned
// before returning the session close error.
func (r *clientRequest) pull(ctx context.Context) (msg Message, final bool, err error) {
	sessionClosed := false
	for {
		if err := ctx.Err(); err != nil {
			return Message{}, false, err
		}

		r.mu.Lock()
		if r.head < len(r.queue) {
			msg = r.queue[r.head]
			r.queue[r.head] = Message{}
			r.head++
			if r.head == len(r.queue) {
				r.queue = r.queue[:0]
				r.head = 0
				final = r.closed
			}
			r.mu.Unlock()
			if final {
				r.completed = true
			}
			return msg, final, nil
		}
		r.mu.Unlock()

		if sessionClosed {
			return Message{}, false, r.sess.closeError()
		}

		select {
		case <-r.notify:
		case <-ctx.Done():
			return Message{}, false, ctx.Err()
		case <-r.sess.ctx.Done():
			// Drain messages queued before session close
			sessionClosed = true
		}
	}
}

// close unregisters r from the session, releases buffered messages, and sends a
// best-effort [AbandonRequest] if r has not completed yet. If r is a Bind
// request, the session is closed.
func (r *clientRequest) close() {
	s := r.sess
	s.mu.Lock()
	delete(s.inflight, r.id)
	s.mu.Unlock()

	if r.resume != nil {
		defer close(r.resume)
	}
	if r.completed {
		return
	}

	r.mu.Lock()
	finalSeen := r.closed
	r.done = true
	r.queue = nil
	r.head = 0
	r.mu.Unlock()

	if r.isBind {
		// A canceled Bind leaves session authentication state unknown.
		_ = s.terminate(errors.New("ldap: bind interrupted"))
	} else if !finalSeen && r.resume == nil {
		// Send Abandon before opMu.rUnlock runs so a waiting Bind or
		// StartTLS cannot write ahead of the Abandon.
		s.sendAbandon(r.id)
	}
}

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
}

// ClientSession is a single multiplexed LDAP v3 session over a [net.Conn].
// ClientSession implements [RoundTripper] and is safe for concurrent use by
// multiple goroutines.
type ClientSession struct {
	localAddr      net.Addr
	remoteAddr     net.Addr
	onNotification func(resp *ExtendedResponse, controls []Control)
	ctx            context.Context //nolint:containedctx // ClientSession owns its lifecycle context.
	cancel         context.CancelCauseFunc

	// Lock ordering: opMu (logical) -> writeMu -> mu.
	opMu    contextRWLock // guards exclusive Bind/StartTLS requests
	writeMu contextLock   // guards writes and upgrades
	conn    Conn          // writes guarded by writeMu

	mu       sync.Mutex
	tlsState *tls.ConnectionState
	nextID   MessageID
	inflight map[MessageID]*clientRequest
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
		cancel:     cancel,
		writeMu:    newContextLock(),
		tlsState:   tlsState,
		nextID:     1,
		inflight:   make(map[MessageID]*clientRequest),
	}
	s.conn.reset(conn)
	if cfg != nil {
		s.conn.MaxMessageSize = cfg.MaxMessageSize
		s.onNotification = cfg.OnNotification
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

// readLoop reads LDAP messages from s.conn and dispatches them to in-flight
// requests or unsolicited notification handling.
func (s *ClientSession) readLoop() {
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
		s.mu.Unlock()

		if req == nil {
			continue
		}

		if !req.push(msg) {
			return
		}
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
	s.cancel(err)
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
	s.cancel(ErrSessionClosed)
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

// RoundTrip implements [RoundTripper].
//
// The following requests have special behavior:
//   - A [*BindRequest] waits for all in-flight operations to complete and
//     blocks new operations until the bind finishes (RFC 4511, section 4.2.1).
//   - An [*AbandonRequest] produces no response.
//   - An [*UnbindRequest] is written, closes the session, and produces no
//     response.
//   - Passing a StartTLS [*ExtendedRequest] returns an error. Callers must use
//     [ClientSession.StartTLS] instead.
func (s *ClientSession) RoundTrip(ctx context.Context, req Request, controls ...Control) iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if req == nil {
			yield(Message{}, errors.New("ldap: nil request"))
			return
		}
		if extReq, ok := req.(*ExtendedRequest); ok && extReq.Name == OIDStartTLS {
			yield(Message{}, errors.New("ldap: use ClientSession.StartTLS for StartTLS"))
			return
		}
		if _, ok := req.(*UnbindRequest); ok {
			s.roundTripUnbind(ctx, controls, yield)
			return
		}
		if aReq, ok := req.(*AbandonRequest); ok {
			s.roundTripAbandon(ctx, aReq, controls, yield)
			return
		}

		_, isBind := req.(*BindRequest)
		if isBind {
			if err := s.opMu.lock(ctx, s.ctx); err != nil {
				yield(Message{}, err)
				return
			}
			defer s.opMu.unlock()
		} else {
			if err := s.opMu.rLock(ctx, s.ctx); err != nil {
				yield(Message{}, err)
				return
			}
			defer s.opMu.rUnlock()
		}

		creq, err := s.sendRequest(ctx, req, controls, false)
		if err != nil {
			yield(Message{}, err)
			return
		}
		defer creq.close() //nolint:contextcheck // Abandon runs after ctx may be canceled, bounded by the session context.

		for {
			msg, final, err := creq.pull(ctx)
			if err != nil {
				yield(Message{}, err)
				return
			}
			if !yield(msg, nil) || final {
				return
			}
		}
	}
}

// roundTripUnbind sends an [UnbindRequest] with optional controls and closes s.
func (s *ClientSession) roundTripUnbind(ctx context.Context, controls []Control, yield func(Message, error) bool) {
	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		yield(Message{}, err)
		return
	}
	id, err := s.allocIDLocked()
	if err != nil {
		s.mu.Unlock()
		yield(Message{}, err)
		return
	}
	s.mu.Unlock()
	err = s.writeMessage(ctx, Message{ID: id, Op: &UnbindRequest{}, Controls: controls})
	_ = s.terminate(ErrSessionClosed)
	if err != nil {
		yield(Message{}, err)
	}
}

// roundTripAbandon writes an [AbandonRequest] and expects no response.
func (s *ClientSession) roundTripAbandon(ctx context.Context, req *AbandonRequest, controls []Control, yield func(Message, error) bool) {
	if err := s.opMu.rLock(ctx, s.ctx); err != nil {
		yield(Message{}, err)
		return
	}
	defer s.opMu.rUnlock()

	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		yield(Message{}, err)
		return
	}
	id, err := s.allocIDLocked()
	s.mu.Unlock()
	if err != nil {
		yield(Message{}, err)
		return
	}

	if err := s.writeMessage(ctx, Message{ID: id, Op: req, Controls: controls}); err != nil {
		yield(Message{}, err)
	}
}

// sendRequest registers a [clientRequest] in s.inflight, writes op with
// controls, and returns the request handle. Callers must call close on the
// returned request.
func (s *ClientSession) sendRequest(ctx context.Context, op Request, controls []Control, pause bool) (*clientRequest, error) {
	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	id, err := s.allocIDLocked()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	_, isBind := op.(*BindRequest)
	req := &clientRequest{
		sess:   s,
		id:     id,
		isBind: isBind,
		notify: make(chan struct{}, 1),
	}
	if pause {
		req.resume = make(chan struct{})
	}
	s.inflight[id] = req
	s.mu.Unlock()

	if err := s.writeMessage(ctx, Message{
		ID:       id,
		Op:       op,
		Controls: controls,
	}); err != nil {
		s.mu.Lock()
		delete(s.inflight, id)
		s.mu.Unlock()

		req.mu.Lock()
		req.done = true
		req.queue = nil
		req.head = 0
		req.mu.Unlock()
		if req.resume != nil {
			close(req.resume)
		}
		return nil, err
	}
	return req, nil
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

	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.closeError(); err != nil {
		return err
	}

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

// sendAbandon sends a best-effort [AbandonRequest] for targetID.
func (s *ClientSession) sendAbandon(targetID MessageID) {
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return
	}
	id, err := s.allocIDLocked()
	s.mu.Unlock()
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(s.ctx, defaultAbandonWriteTimeout)
	defer cancel()
	_ = s.writeMessage(ctx, Message{
		ID: id,
		Op: &AbandonRequest{MessageID: targetID},
	})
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
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
}

// Bind sends a [BindRequest] (defaulting Version to 3) and returns the
// [BindResponse]. Both [ResultSuccess] and [ResultSASLBindInProgress] return a
// nil error. Other LDAP result codes return an [*Error].
//
// Bind waits for all in-flight operations to complete and blocks new operations
// until it finishes.
func (s *ClientSession) Bind(ctx context.Context, req *BindRequest, opts ...RequestOption) (*BindResponse, error) {
	if req == nil {
		return nil, errors.New("ldap: nil bind request")
	}
	bindReq := *req
	if bindReq.Version == 0 {
		bindReq.Version = 3
	}

	resp, err := doSingle[*BindResponse]((&Client{Transport: s}).Do(ctx, &bindReq, opts...))
	if err != nil {
		return nil, err
	}
	if resp.Code != ResultSuccess && resp.Code != ResultSASLBindInProgress {
		return nil, &Error{Result: resp.Result}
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

	if err := s.opMu.lock(ctx, s.ctx); err != nil {
		return err
	}
	defer s.opMu.unlock()

	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		return err
	}
	hasTLS := s.tlsState != nil
	s.mu.Unlock()
	if hasTLS {
		return errors.New("ldap: TLS already active")
	}

	creq, err := s.sendRequest(ctx, &ExtendedRequest{Name: OIDStartTLS}, rc.controls, true)
	if err != nil {
		return err
	}
	defer creq.close() //nolint:contextcheck // Cleanup runs after ctx may be canceled, bounded by the session context.

	msg, _, err := creq.pull(ctx)
	if err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: StartTLS interrupted"))
		}
		return err
	}

	extResp, ok := msg.Op.(*ExtendedResponse)
	if !ok {
		return s.terminate(fmt.Errorf("ldap: unexpected StartTLS response %T", msg.Op))
	}
	if rc.respControls != nil {
		*rc.respControls = msg.Controls
	}
	if extResp.Code != ResultSuccess {
		// Server refused StartTLS; cleartext session remains usable.
		return &Error{Result: extResp.Result}
	}

	if err := s.writeMu.lock(ctx, s.ctx); err != nil {
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: StartTLS interrupted"))
			return ctx.Err()
		}
		return s.terminate(err)
	}
	defer s.writeMu.unlock()

	tc := tls.Client(s.conn.NetConn(), cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		if ctx.Err() != nil {
			_ = s.terminate(errors.New("ldap: StartTLS handshake interrupted"))
			return err
		}
		return s.terminate(err)
	}

	tlsState := tc.ConnectionState()
	s.mu.Lock()
	if err := s.closeError(); err != nil {
		s.mu.Unlock()
		_ = tc.Close()
		return err
	}
	s.conn.reset(tc)
	s.tlsState = &tlsState
	s.mu.Unlock()
	return nil
}
