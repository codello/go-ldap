package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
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

// waitContext waits until ch receives or closes, or until ctx or done finishes.
// It returns ctx.Err() if ctx finishes, or context.Cause(done) if done
// finishes.
func waitContext(ctx, done context.Context, ch <-chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-done.Done():
		return context.Cause(done)
	}
}

// contextLock is a mutual exclusion lock whose blocking acquisition can be
// canceled by context cancellation.
type contextLock chan struct{}

func newContextLock() contextLock {
	l := make(contextLock, 1)
	l <- struct{}{}
	return l
}

// lock acquires l, or returns ctx.Err() or context.Cause(done) if either
// context finishes first.
func (l contextLock) lock(ctx, done context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-l:
		return nil
	default:
	}
	return waitContext(ctx, done, l)
}

// tryLock attempts to acquire l without blocking.
func (l contextLock) tryLock() bool {
	select {
	case <-l:
		return true
	default:
		return false
	}
}

// unlock releases l.
func (l contextLock) unlock() {
	l <- struct{}{}
}

// contextRWLock is a reader/writer lock whose blocking acquisitions can be
// canceled by context cancellation. Writers block new readers while draining
// active ones.
type contextRWLock struct {
	mu      sync.Mutex
	readers waitCounter
	writer  chan struct{} // non-nil while a writer holds or is acquiring the lock
}

// waitWriterLocked waits until no writer is active and checks that neither ctx
// nor done is finished. Callers must hold l.mu.
func (l *contextRWLock) waitWriterLocked(ctx, done context.Context) error {
	for l.writer != nil && done.Err() == nil {
		ch := l.writer
		l.mu.Unlock()
		err := waitContext(ctx, done, ch)
		l.mu.Lock()
		if err != nil {
			return err
		}
	}
	if done.Err() != nil {
		return context.Cause(done)
	}
	return ctx.Err()
}

// rLock acquires a shared lock, or returns ctx.Err() or context.Cause(done) if
// either context finishes first.
func (l *contextRWLock) rLock(ctx, done context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.waitWriterLocked(ctx, done); err != nil {
		return err
	}
	l.readers.add()
	return nil
}

// rUnlock releases a shared lock.
func (l *contextRWLock) rUnlock() {
	l.mu.Lock()
	l.readers.done()
	l.mu.Unlock()
}

// lock acquires an exclusive lock, or returns ctx.Err() or context.Cause(done)
// if either context finishes first.
func (l *contextRWLock) lock(ctx, done context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.waitWriterLocked(ctx, done); err != nil {
		return err
	}

	l.writer = make(chan struct{})

	for !l.readers.isEmpty() && done.Err() == nil {
		ch := l.readers.doneChan()
		l.mu.Unlock()
		err := waitContext(ctx, done, ch)
		l.mu.Lock()
		if err != nil {
			l.unlockLocked()
			return err
		}
	}
	if done.Err() != nil {
		l.unlockLocked()
		return context.Cause(done)
	}
	return nil
}

// unlock releases an exclusive lock.
func (l *contextRWLock) unlock() {
	l.mu.Lock()
	l.unlockLocked()
	l.mu.Unlock()
}

func (l *contextRWLock) unlockLocked() {
	if l.writer == nil {
		return
	}
	close(l.writer)
	l.writer = nil
}
