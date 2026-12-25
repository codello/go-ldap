package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ErrServerClosed is returned by [Server] methods after a call to
// [Server.Shutdown] or [Server.Close].
var ErrServerClosed = errors.New("ldap: server closed")

// Handler responds to an LDAP [Message].
//
// ServeLDAP receives a ctx for the current request. It carries the [*Session]
// and [*Server] (see [SessionFromContext] and [ServerFromContext]). The ctx is
// canceled with [ErrRequestAbandoned] when the request is abandoned or with
// [ErrSessionClosed] when the session closes.
//
// Requests run concurrently in separate goroutines, unless indicated otherwise
// by [Server.Synchronous]. A panic in ServeLDAP is recovered, logged to
// [Server.ErrorLog], and closes the session.
type Handler interface {
	ServeLDAP(ctx context.Context, w ResponseWriter, msg Message)
}

// HandlerFunc adapts an ordinary function to the [Handler] interface.
type HandlerFunc func(ctx context.Context, w ResponseWriter, msg Message)

// ServeLDAP calls f(ctx, w, msg).
func (f HandlerFunc) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	f(ctx, w, msg)
}

// ResponseWriter writes LDAP responses for a single client request.
// It must not be used after [Handler.ServeLDAP] returns.
type ResponseWriter interface {
	// WriteResponse writes resp with optional controls using the request's
	// message ID. It returns [ErrRequestAbandoned] if the request was
	// abandoned and [ErrSessionClosed] if the session has closed.
	WriteResponse(resp Response, controls ...Control) error
}

// Server defines parameters for running an LDAP server.
// The zero value for Server is a valid configuration.
type Server struct {
	// Addr optionally specifies the TCP address for the server to listen on, in
	// the form "host:port". If empty, ":389" is used by [Server.ListenAndServe]
	// and ":636" is used by [Server.ListenAndServeTLS].
	Addr string

	// Handler handles incoming LDAP messages.
	// If nil, a default handler responds with [ResultUnwillingToPerform] to
	// requests that expect a response, responds with [ResultProtocolError] to
	// extended requests, and closes the session on [UnbindRequest].
	//
	// Unless [Server.DisableProtocolDefaults] is true, [Server] wraps Handler
	// with [ProtocolDefaults].
	Handler Handler

	// DisableProtocolDefaults disables the automatic [ProtocolDefaults]
	// middleware around [Server.Handler]. Set this to true to handle raw
	// protocol messages directly or to place middleware (such as logging)
	// outside [ProtocolDefaults].
	DisableProtocolDefaults bool

	// TLSConfig optionally provides a TLS configuration for [Server.ServeTLS],
	// [Server.ListenAndServeTLS], and StartTLS in [ProtocolDefaults].
	TLSConfig *tls.Config

	// Synchronous optionally marks additional messages to be handled
	// synchronously on the session's read loop, pausing reads of further
	// messages until the handler returns. [BindRequest], [UnbindRequest],
	// [AbandonRequest], and StartTLS ([ExtendedRequest] with [OIDStartTLS]) are
	// always handled synchronously.
	Synchronous func(msg Message) bool

	// SessionLimits optionally returns per-session resource limits and
	// timeouts. It is called frequently on active sessions, so implementations
	// should be fast. If nil, [DefaultLimits] is used.
	SessionLimits func(s *Session) Limits

	// BaseContext optionally specifies a function that returns the base context
	// for incoming sessions on this server. If nil, [context.Background] is
	// used. BaseContext must return a non-nil context.
	BaseContext func(net.Listener) context.Context

	// SessionContext optionally specifies a function that modifies the context
	// used for a new session. The provided ctx is derived from BaseContext,
	// carries the [*Session] and [*Server], and is canceled when the session
	// closes. SessionContext must return a non-nil context.
	SessionContext func(ctx context.Context, s *Session) context.Context

	// ErrorLog specifies an optional logger for server errors and recovered
	// handler panics. If nil, [slog.Default] is used.
	ErrorLog *slog.Logger

	inShutdown atomic.Bool

	mu            sync.Mutex
	listeners     map[*onceCloseListener]struct{}
	sessions      map[*Session]struct{}
	sessionsEmpty chan struct{}
	doneChan      chan struct{}
	onShutdown    []func()
}

// ListenAndServe listens on the TCP network address s.Addr (defaulting to
// ":389") and then calls [Server.Serve] to handle incoming sessions.
func (s *Server) ListenAndServe() error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	addr := s.Addr
	if addr == "" {
		addr = ":389"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// ListenAndServeTLS listens on the TCP network address s.Addr (defaulting to
// ":636") and then calls [Server.ServeTLS] to handle incoming TLS sessions.
func (s *Server) ListenAndServeTLS(certFile, keyFile string) error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	addr := s.Addr
	if addr == "" {
		addr = ":636"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	return s.ServeTLS(ln, certFile, keyFile)
}

// ServeTLS accepts incoming TLS connections on l and serves each in its own
// goroutine. If certFile and keyFile are empty, certificates must be provided
// via [Server.TLSConfig].
func (s *Server) ServeTLS(l net.Listener, certFile, keyFile string) error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	var cfg *tls.Config
	if s.TLSConfig != nil {
		cfg = s.TLSConfig.Clone()
	} else {
		cfg = new(tls.Config)
	}

	configHasCert := len(cfg.Certificates) > 0 || cfg.GetCertificate != nil || cfg.GetConfigForClient != nil
	if !configHasCert || certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return s.Serve(tls.NewListener(l, cfg))
}

// Serve accepts incoming connections on l and serves each in its own goroutine.
// Serve always returns a non-nil error and closes l. After [Server.Shutdown] or
// [Server.Close], the returned error is [ErrServerClosed].
func (s *Server) Serve(l net.Listener) error {
	ln := &onceCloseListener{Listener: l}
	defer func() { _ = ln.Close() }()

	if !s.trackListener(ln) {
		return ErrServerClosed
	}
	defer s.untrackListener(ln)

	baseCtx := context.Background()
	if s.BaseContext != nil {
		baseCtx = s.BaseContext(l)
		if baseCtx == nil {
			panic("ldap: BaseContext returned a nil context")
		}
	}
	baseCtx = context.WithValue(baseCtx, serverContextKey, s)

	var tempDelay time.Duration
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if s.inShutdown.Load() {
				return ErrServerClosed
			}
			type temporary interface {
				error
				Temporary() bool
			}
			if te, ok := errors.AsType[temporary](err); ok && te.Temporary() {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay = min(tempDelay*2, time.Second)
				}
				s.logger().Error("ldap: accept error; retrying",
					"err", err,
					"delay", tempDelay,
				)
				timer := time.NewTimer(tempDelay)
				select {
				case <-timer.C:
				case <-s.getDoneChan():
					timer.Stop()
					return ErrServerClosed
				}
				continue
			}
			return err
		}
		tempDelay = 0
		sess := s.newSession(baseCtx, rawConn)
		if !s.trackSession(sess) {
			_ = sess.Close()
			return ErrServerClosed
		}
		go sess.serve()
	}
}

// Shutdown gracefully shuts down the server without interrupting active
// requests. It closes all open listeners, stops reading new requests on active
// sessions, waits for in-flight requests to complete, sends each session a
// Notice of Disconnection with [ResultUnavailable], and closes the sessions.
//
// Shutdown returns any error from closing listeners, or ctx's error if ctx
// expires before all sessions close. Once Shutdown is called, the server
// cannot be reused.
func (s *Server) Shutdown(ctx context.Context) error {
	s.inShutdown.Store(true)

	s.mu.Lock()
	lnErr := s.closeListenersLocked()
	s.closeDoneChanLocked()
	hooks := s.onShutdown
	s.onShutdown = nil
	sessions := make([]*Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	var done chan struct{}
	if len(s.sessions) > 0 {
		if s.sessionsEmpty == nil {
			s.sessionsEmpty = make(chan struct{})
		}
		done = s.sessionsEmpty
	}
	s.mu.Unlock()

	for _, f := range hooks {
		go f()
	}
	for _, sess := range sessions {
		sess.beginShutdown()
	}

	if done == nil {
		return lnErr
	}
	select {
	case <-done:
		return lnErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close immediately closes all active listeners and sessions without sending a
// Notice of Disconnection or waiting for in-flight requests. Close returns any
// error from closing listeners.
func (s *Server) Close() error {
	s.inShutdown.Store(true)

	s.mu.Lock()
	lnErr := s.closeListenersLocked()
	s.closeDoneChanLocked()
	sessions := make([]*Session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	s.mu.Unlock()

	for _, sess := range sessions {
		_ = sess.Close()
	}
	return lnErr
}

// RegisterOnShutdown registers a function to call when [Server.Shutdown] begins.
// Each function runs in its own goroutine; Shutdown does not wait for it to
// return. Registered functions are not called by [Server.Close].
// RegisterOnShutdown panics if f is nil.
func (s *Server) RegisterOnShutdown(f func()) {
	if f == nil {
		panic("ldap: nil shutdown callback")
	}
	s.mu.Lock()
	s.onShutdown = append(s.onShutdown, f)
	s.mu.Unlock()
}

// closeDoneChanLocked closes doneChan once to wake callers blocked in Serve
// backoff. Callers must hold s.mu.
func (s *Server) closeDoneChanLocked() {
	ch := s.getDoneChanLocked()
	select {
	case <-ch:
	default:
		close(ch)
	}
}

// getDoneChan returns a channel that closes when Shutdown or Close begins.
func (s *Server) getDoneChan() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getDoneChanLocked()
}

// getDoneChanLocked returns doneChan, initializing it if needed.
// Callers must hold s.mu.
func (s *Server) getDoneChanLocked() chan struct{} {
	if s.doneChan == nil {
		s.doneChan = make(chan struct{})
	}
	return s.doneChan
}

// trackListener adds ln to the tracked listener set unless the server is
// shutting down.
func (s *Server) trackListener(ln *onceCloseListener) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inShutdown.Load() {
		return false
	}
	if s.listeners == nil {
		s.listeners = make(map[*onceCloseListener]struct{})
	}
	s.listeners[ln] = struct{}{}
	return true
}

// untrackListener removes ln from the tracked listener set.
func (s *Server) untrackListener(ln *onceCloseListener) {
	s.mu.Lock()
	delete(s.listeners, ln)
	s.mu.Unlock()
}

// closeListenersLocked closes every tracked listener and returns any close
// errors. Callers must hold s.mu.
func (s *Server) closeListenersLocked() error {
	var errs []error
	for ln := range s.listeners {
		if err := ln.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	clear(s.listeners)
	return errors.Join(errs...)
}

// trackSession adds sess to the active session set unless the server is
// shutting down.
func (s *Server) trackSession(sess *Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inShutdown.Load() {
		return false
	}
	if s.sessions == nil {
		s.sessions = make(map[*Session]struct{})
	}
	s.sessions[sess] = struct{}{}
	return true
}

// untrackSession removes sess from the active session set and wakes any
// Shutdown waiters once no sessions remain.
func (s *Server) untrackSession(sess *Session) {
	s.mu.Lock()
	delete(s.sessions, sess)
	if len(s.sessions) == 0 && s.sessionsEmpty != nil {
		close(s.sessionsEmpty)
		s.sessionsEmpty = nil
	}
	s.mu.Unlock()
}

// newSession initializes a [Session] owned by s over rawConn.
func (s *Server) newSession(parent context.Context, rawConn net.Conn) *Session {
	ctx, cancel := context.WithCancelCause(parent)
	pc := &peekConn{Conn: rawConn}
	sess := &Session{
		server:     s,
		localAddr:  rawConn.LocalAddr(),
		remoteAddr: rawConn.RemoteAddr(),
		ctx:        ctx,
		cancel:     cancel,
		peek:       pc,
		conn:       NewConn(pc),
		inflight:   make(map[MessageID]*inflightRequest),
	}
	sess.setTLSStateFromConn(rawConn)
	return sess
}

// isSynchronous reports whether msg must be handled synchronously on s.
// Bind, Unbind, Abandon, and StartTLS are always synchronous; s.Synchronous
// may mark additional messages as synchronous.
func (s *Server) isSynchronous(msg Message) bool {
	switch op := msg.Op.(type) {
	case *BindRequest, *UnbindRequest, *AbandonRequest:
		return true
	case *ExtendedRequest:
		if op.Name == OIDStartTLS {
			return true
		}
	}
	return s.Synchronous != nil && s.Synchronous(msg)
}

// logger returns s.ErrorLog, falling back to [slog.Default].
func (s *Server) logger() *slog.Logger {
	if s.ErrorLog != nil {
		return s.ErrorLog
	}
	return slog.Default()
}

// onceCloseListener wraps a [net.Listener] so Close is called at most once.
type onceCloseListener struct {
	net.Listener
	once     sync.Once
	closeErr error
}

func (oc *onceCloseListener) Close() error {
	oc.once.Do(func() { oc.closeErr = oc.Listener.Close() })
	return oc.closeErr
}

// defaultHandler is used when [Server.Handler] is nil.
type defaultHandler struct{}

func (defaultHandler) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	res := Result{Code: ResultUnwillingToPerform}
	switch msg.Op.(type) {
	case *BindRequest:
		_ = w.WriteResponse(&BindResponse{Result: res})
	case *UnbindRequest:
		_ = SessionFromContext(ctx).Close()
	case *SearchRequest:
		_ = w.WriteResponse(&SearchResultDone{Result: res})
	case *ModifyRequest:
		_ = w.WriteResponse(&ModifyResponse{Result: res})
	case *AddRequest:
		_ = w.WriteResponse(&AddResponse{Result: res})
	case *DelRequest:
		_ = w.WriteResponse(&DelResponse{Result: res})
	case *ModifyDNRequest:
		_ = w.WriteResponse(&ModifyDNResponse{Result: res})
	case *CompareRequest:
		_ = w.WriteResponse(&CompareResponse{Result: res})
	case *ExtendedRequest:
		_ = w.WriteResponse(&ExtendedResponse{Code: ResultProtocolError})
	}
}
