package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// ErrRequestAbandoned is returned by [ResponseWriter.WriteResponse] when the
// request has been abandoned, and is the cancellation cause of an abandoned
// request's context.
var ErrRequestAbandoned = errors.New("ldap: request abandoned")

// ErrSessionClosed is returned by session and response operations after the
// session has closed, and is the cancellation cause of a closed session's
// context.
var ErrSessionClosed = errors.New("ldap: session closed")

// ErrNotSynchronous is returned by [Session.Upgrade] when called outside a
// synchronous request.
var ErrNotSynchronous = errors.New("ldap: upgrade requires synchronous request")

var (
	errSessionDraining = errors.New("ldap: session draining")

	// aLongTimeAgo is a non-zero time far in the past, used to abort a pending
	// Peek during graceful Shutdown without closing the connection.
	aLongTimeAgo = time.Unix(1, 0)
)

const defaultShutdownWriteTimeout = 5 * time.Second

type contextKey int

const (
	sessionContextKey contextKey = iota
	serverContextKey
)

// SessionFromContext returns the [*Session] stored in ctx, or nil if none is
// present.
func SessionFromContext(ctx context.Context) *Session {
	s, _ := ctx.Value(sessionContextKey).(*Session)
	return s
}

// ServerFromContext returns the [*Server] stored in ctx, or nil if none is
// present.
func ServerFromContext(ctx context.Context) *Server {
	s, _ := ctx.Value(serverContextKey).(*Server)
	return s
}

// sessionState tracks the lifecycle state of a [Session].
type sessionState int

const (
	sessionOpen sessionState = iota
	sessionDraining
	sessionClosed
)

// inflightRequest tracks the lifecycle of a single dispatched request.
type inflightRequest struct {
	id        MessageID
	cancel    context.CancelCauseFunc
	abandoned atomic.Bool
	done      atomic.Bool
}

// Session holds the state and transport of an active LDAP session.
// All exported methods on Session are safe for concurrent use.
type Session struct {
	server     *Server
	localAddr  net.Addr
	remoteAddr net.Addr
	ctx        context.Context
	cancel     context.CancelCauseFunc

	// Lock ordering: writeMu must be acquired before mu when both are held.
	writeMu sync.Mutex
	conn    *Conn

	mu          sync.Mutex
	peek        *peekConn // swapped only under both writeMu and mu
	state       sessionState
	waiting     bool
	idleArmed   bool
	idleTimeout time.Duration
	hsCancel    context.CancelFunc
	tlsState    *tls.ConnectionState
	authzID     AuthzID
	syncReq     *inflightRequest
	inflight    map[MessageID]*inflightRequest
	emptyCh     chan struct{}

	wg sync.WaitGroup
}

// serve runs the full lifecycle of the session on its dedicated read goroutine.
func (s *Session) serve() {
	defer func() {
		if r := recover(); r != nil {
			s.server.logger().Error("ldap: panic serving session",
				"remote", s.remoteAddr,
				"panic", r,
				"stack", string(debug.Stack()),
			)
		}
		_ = s.Close()
		s.wg.Wait()
		s.server.untrackSession(s)
	}()

	if hc, ok := s.peek.Conn.(interface{ HandshakeContext(context.Context) error }); ok {
		var (
			hsCtx    context.Context
			hsCancel context.CancelFunc
		)
		if rt := s.server.sessionLimits(s).ReadTimeout; rt > 0 {
			hsCtx, hsCancel = context.WithTimeout(s.ctx, rt)
		} else {
			hsCtx, hsCancel = context.WithCancel(s.ctx)
		}

		s.mu.Lock()
		if s.state != sessionOpen {
			s.mu.Unlock()
			hsCancel()
			return
		}
		s.hsCancel = hsCancel
		s.mu.Unlock()

		err := hc.HandshakeContext(hsCtx)
		hsCancel()

		s.mu.Lock()
		s.hsCancel = nil
		if err != nil {
			draining := s.state == sessionDraining
			s.mu.Unlock()
			if !draining {
				s.server.logger().Error("ldap: TLS handshake failed",
					"remote", s.remoteAddr,
					"err", err,
				)
			}
			return
		}
		s.setTLSStateFromConn(s.peek.Conn)
		s.mu.Unlock()
	}

	ctx := context.WithValue(s.ctx, sessionContextKey, s)
	if s.server.SessionContext != nil {
		ctx = s.server.SessionContext(ctx, s)
		if ctx == nil {
			panic("ldap: SessionContext returned a nil context")
		}
	}

	for {
		limits := s.server.sessionLimits(s)
		msg, err := s.readMessage(limits)
		if err != nil {
			if errors.Is(err, errSessionDraining) {
				s.wg.Wait()
				_ = s.Disconnect(ResultUnavailable, "server shutting down")
			}
			return
		}
		if msg.ID == 0 {
			_ = s.Disconnect(ResultProtocolError, "message ID must be non-zero")
			return
		}

		synchronous := s.server.isSynchronous(msg)

		s.mu.Lock()
		if s.state == sessionClosed {
			s.mu.Unlock()
			return
		}
		if _, exists := s.inflight[msg.ID]; exists {
			s.mu.Unlock()
			_ = s.Disconnect(ResultProtocolError, "duplicate message ID")
			return
		}
		if !synchronous && limits.MaxPending > 0 && len(s.inflight) >= limits.MaxPending {
			s.mu.Unlock()
			_ = s.Disconnect(ResultUnavailable, "too many pending requests")
			return
		}
		reqCtx, reqCancel := context.WithCancelCause(ctx)
		req := &inflightRequest{id: msg.ID, cancel: reqCancel}
		if synchronous {
			s.syncReq = req
		} else {
			s.inflight[req.id] = req
		}
		s.mu.Unlock()

		if synchronous {
			s.invokeHandler(reqCtx, req, msg)
		} else {
			s.wg.Go(func() {
				s.invokeHandler(reqCtx, req, msg)
			})
		}
	}
}

// beginShutdown stops the read loop from accepting further messages once any
// message currently being read completes, and aborts any pending TLS handshake.
func (s *Session) beginShutdown() {
	s.mu.Lock()
	var hsCancel context.CancelFunc
	if s.state == sessionOpen {
		s.state = sessionDraining
		if s.waiting {
			_ = s.peek.SetReadDeadline(aLongTimeAgo)
		}
		hsCancel = s.hsCancel
	}
	s.mu.Unlock()
	if hsCancel != nil {
		hsCancel()
	}
}

// invokeHandler runs the server handler for a single request, recovers any
// panic (closing the session), and cleans up request tracking on return.
func (s *Session) invokeHandler(ctx context.Context, req *inflightRequest, msg Message) {
	defer func() {
		req.done.Store(true)
		req.cancel(nil)
		if r := recover(); r != nil {
			s.server.logger().Error("ldap: panic serving request",
				"remote", s.remoteAddr,
				"messageID", msg.ID,
				"panic", r,
				"stack", string(debug.Stack()),
			)
			_ = s.Close()
		}
		s.finishRequest(req)
	}()

	h := s.server.Handler
	if h == nil {
		h = defaultHandler{}
	}
	if !s.server.DisableProtocolDefaults {
		h = ProtocolDefaults(h)
	}
	w := &responseWriter{sess: s, req: req}
	h.ServeLDAP(ctx, w, msg)
}

// setTLSStateFromConn updates tlsState if c exposes a completed TLS handshake.
// Callers must hold s.mu or call during initialization.
func (s *Session) setTLSStateFromConn(c net.Conn) {
	if cs, ok := c.(interface{ ConnectionState() tls.ConnectionState }); ok {
		if st := cs.ConnectionState(); st.HandshakeComplete {
			s.tlsState = &st
		}
	}
}

// LocalAddr returns the local network address of the session.
func (s *Session) LocalAddr() net.Addr {
	return s.localAddr
}

// RemoteAddr returns the remote network address of the session.
func (s *Session) RemoteAddr() net.Addr {
	return s.remoteAddr
}

// TLSConnectionState returns the active TLS connection state of the session.
// It returns false if TLS is not active.
func (s *Session) TLSConnectionState() (tls.ConnectionState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsState == nil {
		return tls.ConnectionState{}, false
	}
	return *s.tlsState, true
}

// AuthzID returns the current authorization identity of the session.
func (s *Session) AuthzID() AuthzID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authzID
}

// SetAuthzID sets the authorization identity of the session.
func (s *Session) SetAuthzID(id AuthzID) {
	s.mu.Lock()
	s.authzID = id
	s.mu.Unlock()
}

// InFlight returns the number of asynchronous requests currently in progress
// on the session.
func (s *Session) InFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.inflight)
}

// Abandon cancels the context of the asynchronous in-flight request with
// messageID and prevents it from writing further responses. Synchronous
// requests cannot be abandoned. If no matching request is in progress, Abandon
// does nothing.
func (s *Session) Abandon(messageID MessageID) {
	s.mu.Lock()
	req := s.inflight[messageID]
	var cancel context.CancelCauseFunc
	if req != nil {
		req.abandoned.Store(true)
		cancel = req.cancel
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel(ErrRequestAbandoned)
	}
}

// AbandonAll cancels all asynchronous requests currently in progress on the
// session and prevents them from writing further responses. An active
// synchronous request is not affected.
func (s *Session) AbandonAll() {
	s.mu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(s.inflight))
	for _, req := range s.inflight {
		req.abandoned.Store(true)
		cancels = append(cancels, req.cancel)
	}
	s.mu.Unlock()

	for _, cancel := range cancels {
		cancel(ErrRequestAbandoned)
	}
}

// Wait blocks until all in-flight asynchronous requests complete, ctx is done,
// or the session closes (returning nil, ctx's error, or [ErrSessionClosed]).
// Callers must not invoke Wait from an asynchronous request handler on the
// same session, or it will deadlock.
func (s *Session) Wait(ctx context.Context) error {
	s.mu.Lock()
	if len(s.inflight) == 0 {
		s.mu.Unlock()
		return nil
	}
	if s.state == sessionClosed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.emptyCh == nil {
		s.emptyCh = make(chan struct{})
	}
	ch := s.emptyCh
	s.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-s.ctx.Done():
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Upgrade replaces the underlying [net.Conn] with the connection returned by
// fn, for example to negotiate StartTLS or a SASL security layer. It must be
// called during a synchronous request, or it returns [ErrNotSynchronous].
// Upgrade does not wait for in-flight asynchronous requests; callers should
// call [Session.Wait] first if required.
//
// If fn establishes TLS, it must complete the handshake before returning so
// that [Session.TLSConnectionState] reflects it. If fn returns an error or a
// nil connection, Upgrade closes the session. Upgrade panics if fn is nil.
func (s *Session) Upgrade(fn func(net.Conn) (net.Conn, error)) error {
	if fn == nil {
		panic("ldap: nil upgrade function")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.syncReq == nil {
		s.mu.Unlock()
		return ErrNotSynchronous
	}
	if s.peek.hasByte {
		s.mu.Unlock()
		return errors.New("ldap: cannot upgrade with buffered input")
	}
	rawConn := s.peek.Conn
	s.mu.Unlock()

	upgraded, err := fn(rawConn)
	if err != nil {
		_ = s.Close()
		return err
	}
	if upgraded == nil {
		_ = s.Close()
		return errors.New("ldap: upgrade returned nil connection")
	}

	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		_ = upgraded.Close()
		return ErrSessionClosed
	}
	newPeek := &peekConn{Conn: upgraded}
	s.peek = newPeek
	s.conn.reset(newPeek)
	s.setTLSStateFromConn(upgraded)
	s.mu.Unlock()
	return nil
}

// Notify sends an unsolicited notification with message ID 0 (RFC 4511,
// section 4.4).
func (s *Session) Notify(resp *ExtendedResponse, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil notification")
	}
	return s.writeMessage(nil, Message{
		ID:       0,
		Op:       resp,
		Controls: controls,
	})
}

// readMessage waits for and decodes the next message from the session
// connection while applying limits. On size, decode, or timeout errors, it
// sends a Notice of Disconnection and closes the session.
func (s *Session) readMessage(limits Limits) (Message, error) {
	s.mu.Lock()
	switch s.state {
	case sessionDraining:
		s.mu.Unlock()
		return Message{}, errSessionDraining
	case sessionClosed:
		s.mu.Unlock()
		return Message{}, ErrSessionClosed
	}
	pc := s.peek
	s.waiting = true
	s.idleTimeout = limits.IdleTimeout
	s.setIdleDeadlineLocked()
	s.mu.Unlock()

	err := pc.Peek()

	s.mu.Lock()
	s.waiting = false
	draining := s.state == sessionDraining
	idleArmed := s.idleArmed
	s.idleArmed = false
	s.mu.Unlock()

	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if draining {
				return Message{}, errSessionDraining
			}
			if idleArmed {
				_ = s.Disconnect(ResultUnavailable, "idle timeout")
				return Message{}, err
			}
		}
		return Message{}, err
	}

	s.conn.MaxMessageSize = limits.MaxMessageSize
	if limits.ReadTimeout > 0 {
		_ = pc.SetReadDeadline(time.Now().Add(limits.ReadTimeout))
	} else {
		_ = pc.SetReadDeadline(time.Time{})
	}
	msg, err := s.conn.ReadMessage()
	// Clear the read deadline so synchronous handlers (such as StartTLS Upgrade)
	// do not inherit a stale per-message read deadline.
	_ = pc.SetReadDeadline(time.Time{})
	if err != nil {
		if errors.Is(err, ErrMessageTooLarge) {
			_ = s.Disconnect(ResultProtocolError, "message too large")
		} else if _, ok := errors.AsType[*DecodeError](err); ok {
			_ = s.Disconnect(ResultProtocolError, "malformed message")
		} else if limits.ReadTimeout > 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			_ = s.Disconnect(ResultUnavailable, "read timeout")
		}
		return Message{}, err
	}
	return msg, nil
}

// writeMessage serializes writing msg to the session connection. If req is
// non-nil, it verifies that req has neither been abandoned nor finished before
// writing.
func (s *Session) writeMessage(req *inflightRequest, msg Message) error {
	wt := s.server.sessionLimits(s).WriteTimeout

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if req != nil {
		if req.abandoned.Load() {
			return ErrRequestAbandoned
		}
		if req.done.Load() {
			return errors.New("ldap: response written after handler returned")
		}
	}
	s.mu.Lock()
	closed := s.state == sessionClosed
	s.mu.Unlock()
	if closed {
		return ErrSessionClosed
	}
	return s.writeMessageLocked(msg, wt)
}

// writeMessageLocked writes msg with write timeout wt. During graceful
// shutdown, a fallback write deadline is applied if wt is non-positive.
// Callers must hold s.writeMu.
func (s *Session) writeMessageLocked(msg Message, wt time.Duration) error {
	if wt <= 0 {
		s.mu.Lock()
		draining := s.state == sessionDraining
		s.mu.Unlock()
		if draining {
			wt = defaultShutdownWriteTimeout
		}
	}
	if wt > 0 {
		_ = s.peek.SetWriteDeadline(time.Now().Add(wt))
		defer func() { _ = s.peek.SetWriteDeadline(time.Time{}) }()
	}
	return s.conn.WriteMessage(msg)
}

// Disconnect sends a Notice of Disconnection (RFC 4511, section 4.4.1) with
// code and diagnostic message, then closes the session. Calling Disconnect on a
// closed session has no effect and returns nil.
func (s *Session) Disconnect(code ResultCode, message string) error {
	wt := s.server.sessionLimits(s).WriteTimeout

	s.writeMu.Lock()

	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		s.writeMu.Unlock()
		return nil
	}
	s.mu.Unlock()

	writeErr := s.writeMessageLocked(Message{
		ID: 0,
		Op: &ExtendedResponse{
			Code:              code,
			DiagnosticMessage: message,
			Name:              OIDNoticeOfDisconnection,
		},
	}, wt)

	s.mu.Lock()
	alreadyClosed := s.state == sessionClosed
	s.state = sessionClosed
	s.mu.Unlock()
	s.writeMu.Unlock()

	if alreadyClosed {
		return writeErr
	}
	s.cancel(ErrSessionClosed)
	closeErr := s.conn.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// Close closes the underlying connection and cancels the session context.
// Calling Close more than once has no effect and returns nil.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return nil
	}
	s.state = sessionClosed
	s.mu.Unlock()

	s.cancel(ErrSessionClosed)
	return s.conn.Close()
}

// setIdleDeadlineLocked arms or clears the read deadline for the session's
// idle timeout. Callers must hold s.mu.
func (s *Session) setIdleDeadlineLocked() {
	if s.state != sessionOpen || !s.waiting {
		return
	}
	if len(s.inflight) == 0 && s.idleTimeout > 0 {
		s.idleArmed = true
		_ = s.peek.SetReadDeadline(time.Now().Add(s.idleTimeout))
	} else {
		s.idleArmed = false
		_ = s.peek.SetReadDeadline(time.Time{})
	}
}

// finishRequest clears req from either the synchronous slot or the in-flight
// table and wakes waiters when no asynchronous requests remain.
func (s *Session) finishRequest(req *inflightRequest) {
	s.mu.Lock()
	if s.syncReq == req {
		s.syncReq = nil
	} else {
		delete(s.inflight, req.id)
		if len(s.inflight) == 0 {
			if s.emptyCh != nil {
				close(s.emptyCh)
				s.emptyCh = nil
			}
			s.setIdleDeadlineLocked()
		}
	}
	s.mu.Unlock()
}

// responseWriter writes responses for a single request on a [Session].
type responseWriter struct {
	sess *Session
	req  *inflightRequest
}

// WriteResponse implements [ResponseWriter].
func (w *responseWriter) WriteResponse(resp Response, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil response")
	}
	return w.sess.writeMessage(w.req, Message{
		ID:       w.req.id,
		Op:       resp,
		Controls: controls,
	})
}

// peekConn wraps a [net.Conn] with a single-byte peek buffer so the server can
// wait for the next message (with an idle timeout or shutdown abort) without
// consuming bytes from the stream.
//
// peekConn intentionally does not implement [io.ByteReader] so [tlv.Decoder]
// keeps its own bounded reader and never reads past a message boundary.
type peekConn struct {
	net.Conn
	hasByte bool
	b       byte
}

// Peek blocks until at least one byte is available from the underlying
// connection, buffering that single byte for the next Read call.
func (p *peekConn) Peek() error {
	if p.hasByte {
		return nil
	}
	var buf [1]byte
	n, err := p.Conn.Read(buf[:])
	if n == 1 {
		p.b = buf[0]
		p.hasByte = true
		return nil
	}
	return err
}

// Read returns the peeked byte first, if present, and otherwise reads directly
// from the underlying connection.
func (p *peekConn) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if p.hasByte {
		dst[0] = p.b
		p.hasByte = false
		return 1, nil
	}
	return p.Conn.Read(dst)
}
