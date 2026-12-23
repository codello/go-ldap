package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// ErrRequestAbandoned is returned by [ResponseWriter.SendResponse] when the
// request has been abandoned.
var ErrRequestAbandoned = errors.New("ldap: request abandoned")

// ErrSessionClosed is returned by session and response operations after the
// session has closed.
var ErrSessionClosed = errors.New("ldap: session closed")

// ErrNotSynchronous is returned by [Session.Upgrade] when called outside a
// synchronous request.
var ErrNotSynchronous = errors.New("ldap: upgrade requires synchronous request")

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

// inflightRequest tracks the lifecycle of a single dispatched request.
type inflightRequest struct {
	id        MessageID
	cancel    context.CancelFunc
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
	cancel     context.CancelFunc

	// Lock ordering: writeMu must be acquired before mu when both are held.
	writeMu sync.Mutex
	conn    *Conn

	mu       sync.Mutex
	closed   bool
	tlsState *tls.ConnectionState
	authzID  AuthzID
	syncReq  *inflightRequest
	inflight map[MessageID]*inflightRequest
	emptyCh  chan struct{}

	wg sync.WaitGroup
}

// serve runs the full lifecycle of the session on its dedicated read goroutine.
func (s *Session) serve() {
	defer func() {
		_ = s.Close()
		s.wg.Wait()
	}()

	if tc, ok := s.conn.NetConn().(*tls.Conn); ok {
		if err := tc.HandshakeContext(s.ctx); err != nil {
			s.server.logger().Error("ldap: TLS handshake failed",
				"remote", s.remoteAddr,
				"err", err,
			)
			return
		}
		s.mu.Lock()
		s.setTLSStateFromConn(tc)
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
		msg, err := s.readMessage()
		if err != nil {
			return
		}
		if msg.ID == 0 {
			_ = s.Disconnect(ResultProtocolError, "message ID must be non-zero")
			return
		}

		synchronous := s.server.isSynchronous(msg)

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if _, exists := s.inflight[msg.ID]; exists {
			s.mu.Unlock()
			_ = s.Disconnect(ResultProtocolError, "duplicate message ID")
			return
		}
		reqCtx, reqCancel := context.WithCancel(ctx)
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

// invokeHandler runs the server handler for a single request, recovers any
// panic (closing the session), and cleans up request tracking on return.
func (s *Session) invokeHandler(ctx context.Context, req *inflightRequest, msg Message) {
	defer func() {
		req.done.Store(true)
		req.cancel()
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

// Abandon cancels the context of the in-flight request with messageID and
// prevents it from writing further responses. If no matching request is in
// progress, Abandon does nothing.
func (s *Session) Abandon(messageID MessageID) {
	s.mu.Lock()
	req := s.inflight[messageID]
	if req == nil && s.syncReq != nil && s.syncReq.id == messageID {
		req = s.syncReq
	}
	var cancel context.CancelFunc
	if req != nil {
		req.abandoned.Store(true)
		cancel = req.cancel
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
}

// AbandonAll cancels all asynchronous requests currently in progress on the
// session and prevents them from writing further responses. An active
// synchronous request is not affected.
func (s *Session) AbandonAll() {
	s.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.inflight))
	for _, req := range s.inflight {
		req.abandoned.Store(true)
		cancels = append(cancels, req.cancel)
	}
	s.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

// Wait blocks until all asynchronous requests currently in progress have
// completed, ctx is done, or the session closes. Callers must not invoke Wait
// from an asynchronous request handler on the same session, as that request
// cannot complete while Wait blocks.
func (s *Session) Wait(ctx context.Context) error {
	s.mu.Lock()
	if len(s.inflight) == 0 {
		s.mu.Unlock()
		return nil
	}
	if s.closed {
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

// Upgrade replaces the underlying network connection with the connection
// returned by fn, for example to negotiate StartTLS or a SASL security layer.
// Upgrade is only permitted while a synchronous request is running; otherwise
// it returns [ErrNotSynchronous].
//
// Upgrade panics if fn is nil.
func (s *Session) Upgrade(fn func(net.Conn) (net.Conn, error)) error {
	if fn == nil {
		panic("ldap: nil upgrade function")
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.syncReq == nil {
		s.mu.Unlock()
		return ErrNotSynchronous
	}
	rawConn := s.conn.NetConn()
	s.mu.Unlock()

	upgraded, err := fn(rawConn)
	if err != nil {
		return err
	}
	if upgraded == nil {
		return errors.New("ldap: upgrade returned nil connection")
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = upgraded.Close()
		return ErrSessionClosed
	}
	s.conn.reset(upgraded)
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

// readMessage reads the next message from the session connection. On size or
// decode errors, it sends a Notice of Disconnection and closes the session.
func (s *Session) readMessage() (Message, error) {
	msg, err := s.conn.ReadMessage()
	if err != nil {
		if errors.Is(err, ErrMessageTooLarge) {
			_ = s.Disconnect(ResultProtocolError, "message too large")
		} else if _, ok := errors.AsType[*DecodeError](err); ok {
			_ = s.Disconnect(ResultProtocolError, "malformed message")
		}
		return Message{}, err
	}
	return msg, nil
}

// writeMessage serializes writing msg to the session connection. If req is
// non-nil, it verifies that req has neither been abandoned nor finished before
// writing.
func (s *Session) writeMessage(req *inflightRequest, msg Message) error {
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
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return ErrSessionClosed
	}
	return s.conn.WriteMessage(msg)
}

// Disconnect sends a Notice of Disconnection unsolicited notification
// (RFC 4511, section 4.4.1) with code and optional diagnostic message, then
// closes the session. Calling Disconnect on an already closed session has no
// effect.
func (s *Session) Disconnect(code ResultCode, message string) error {
	s.writeMu.Lock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.writeMu.Unlock()
		return nil
	}
	s.mu.Unlock()

	writeErr := s.conn.WriteMessage(Message{
		ID: 0,
		Op: &ExtendedResponse{
			Code:              code,
			DiagnosticMessage: message,
			Name:              OIDNoticeOfDisconnection,
		},
	})

	s.mu.Lock()
	alreadyClosed := s.closed
	s.closed = true
	s.mu.Unlock()
	s.writeMu.Unlock()

	if alreadyClosed {
		return writeErr
	}
	s.cancel()
	closeErr := s.conn.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// Close closes the underlying connection and cancels the session context.
// Calling Close more than once has no effect.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	s.cancel()
	return s.conn.Close()
}

// finishRequest clears req from either the synchronous slot or the in-flight
// table and wakes waiters when no asynchronous requests remain.
func (s *Session) finishRequest(req *inflightRequest) {
	s.mu.Lock()
	if s.syncReq == req {
		s.syncReq = nil
	} else {
		delete(s.inflight, req.id)
		if len(s.inflight) == 0 && s.emptyCh != nil {
			close(s.emptyCh)
			s.emptyCh = nil
		}
	}
	s.mu.Unlock()
}

// responseWriter writes responses for a single request on a [Session].
type responseWriter struct {
	sess *Session
	req  *inflightRequest
}

// SendResponse implements [ResponseWriter].
func (w *responseWriter) SendResponse(resp Response, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil response")
	}
	return w.sess.writeMessage(w.req, Message{
		ID:       w.req.id,
		Op:       resp,
		Controls: controls,
	})
}
