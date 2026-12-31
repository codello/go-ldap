package ldap

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"maps"
	"net"
	"os"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Errors returned by [Server] and [ServerSession].
var (
	// ErrServerClosed is returned by [Server] methods after a call to
	// [Server.Shutdown] or [Server.Close].
	ErrServerClosed = errors.New("ldap: server closed")

	// ErrRequestAbandoned is returned by [ResponseWriter.WriteResponse] and request
	// contexts when the request has been abandoned.
	ErrRequestAbandoned = errors.New("ldap: request abandoned")

	// ErrRequestCanceled is used as the request context cancellation cause when
	// cancellation is requested via [ServerSession.Cancel].
	//
	// Note that RFC 3909 requires that a successful cancellation does not leave
	// any observable changes to directory data.
	ErrRequestCanceled = errors.New("ldap: request canceled")

	// ErrSessionClosed is returned by session and response operations after the
	// session has closed.
	ErrSessionClosed = errors.New("ldap: session closed")
)

// Handler responds to an LDAP [Message].
//
// ServeLDAP receives a ctx for the current request. It carries the
// [*ServerSession] and [*Server] (see [SessionFromContext] and
// [ServerFromContext]). The ctx indicates the lifetime of the request. It is
// canceled when one of the following occurs:
//
//   - The request is abandoned via [ServerSession.Abandon].
//   - The request is canceled via [ServerSession.Cancel].
//   - The session closes.
//   - The handler returns.
//
// When ctx is canceled with [ErrRequestCanceled], the handler must still write
// a final response: write [ResultCanceled] only if the operation was canceled
// without taking effect, or write the normal final response if it cannot be
// canceled or has already taken effect.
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
	WriteResponse(resp ResponseOp, controls ...Control) error
}

// WriteResult writes the [ResponseOp] for op carrying res and optional controls
// to w. If op is not a [RequestOp] that expects a response, WriteResult writes
// nothing and returns nil.
func WriteResult(w ResponseWriter, op ProtocolOp, res Result, controls ...Control) error {
	var resp ResponseOp
	switch op.(type) {
	case *BindRequest:
		resp = &BindResponse{Result: res}
	case *SearchRequest:
		resp = &SearchResultDone{Result: res}
	case *ModifyRequest:
		resp = &ModifyResponse{Result: res}
	case *AddRequest:
		resp = &AddResponse{Result: res}
	case *DelRequest:
		resp = &DelResponse{Result: res}
	case *ModifyDNRequest:
		resp = &ModifyDNResponse{Result: res}
	case *CompareRequest:
		resp = &CompareResponse{Result: res}
	case *ExtendedRequest:
		resp = &ExtendedResponse{Result: res}
	default:
		return nil
	}
	return w.WriteResponse(resp, controls...)
}

type contextKey int

const (
	sessionContextKey     contextKey = iota // *ServerSession
	serverContextKey                        // *Server
	syncRequestContextKey                   // *sessionRequest (synchronous requests expecting a response)
)

// SessionFromContext returns the [*ServerSession] stored in ctx, or nil if none
// is present.
func SessionFromContext(ctx context.Context) *ServerSession {
	s, _ := ctx.Value(sessionContextKey).(*ServerSession)
	return s
}

// ServerFromContext returns the [*Server] stored in ctx, or nil if none is
// present.
func ServerFromContext(ctx context.Context) *Server {
	s, _ := ctx.Value(serverContextKey).(*Server)
	return s
}

// Default limit values used by [DefaultLimits].
const (
	defaultAnonMaxMessageSize = 256 << 10 // 256 KiB
	defaultAuthMaxMessageSize = 4 << 20   // 4 MiB
	defaultAnonMaxPending     = 100
	defaultAuthMaxPending     = 1000
	defaultReadTimeout        = 30 * time.Second
	defaultWriteTimeout       = 30 * time.Second
)

// Limits configures per-session resource limits and timeouts on a [Server].
//
// For every field, a zero value selects the default from [DefaultLimits], and
// a negative value disables the limit or timeout.
type Limits struct {
	// MaxMessageSize is the maximum contents length of an incoming message in
	// bytes, excluding its outer TLV header. Exceeding it disconnects the
	// session with [ResultProtocolError].
	MaxMessageSize int

	// MaxPending is the maximum number of pending requests allowed on a
	// session. Synchronous requests do not count toward this limit. Exceeding
	// it disconnects the session with [ResultUnavailable].
	MaxPending int

	// IdleTimeout is the maximum duration a session may remain idle between
	// messages while no requests are in progress. [DefaultLimits] leaves this
	// disabled (0). Exceeding it disconnects the session with
	// [ResultUnavailable].
	IdleTimeout time.Duration

	// ReadTimeout is the maximum duration allowed to read the remainder of a
	// message after its first byte arrives. Exceeding it disconnects the
	// session with [ResultUnavailable].
	ReadTimeout time.Duration

	// WriteTimeout is the maximum duration allowed to write a single outgoing
	// message.
	WriteTimeout time.Duration
}

// DefaultLimits returns the default [Limits] for s.
// Authenticated sessions receive higher message-size and pending-request
// limits than anonymous sessions. IdleTimeout is disabled by default.
func DefaultLimits(s *ServerSession) Limits {
	l := Limits{
		MaxMessageSize: defaultAnonMaxMessageSize,
		MaxPending:     defaultAnonMaxPending,
		ReadTimeout:    defaultReadTimeout,
		WriteTimeout:   defaultWriteTimeout,
	}
	if s != nil && !s.AuthzID().IsAnonymous() {
		l.MaxMessageSize = defaultAuthMaxMessageSize
		l.MaxPending = defaultAuthMaxPending
	}
	return l
}

// sessionLimits resolves the effective [Limits] for sess, replacing zero fields
// with values from [DefaultLimits].
func (s *Server) sessionLimits(sess *ServerSession) Limits {
	if s.SessionLimits == nil {
		return DefaultLimits(sess)
	}
	l := s.SessionLimits(sess)
	if l.MaxMessageSize != 0 && l.MaxPending != 0 &&
		l.ReadTimeout != 0 && l.WriteTimeout != 0 {
		return l
	}
	def := DefaultLimits(sess)
	l.MaxMessageSize = cmp.Or(l.MaxMessageSize, def.MaxMessageSize)
	l.MaxPending = cmp.Or(l.MaxPending, def.MaxPending)
	l.ReadTimeout = cmp.Or(l.ReadTimeout, def.ReadTimeout)
	l.WriteTimeout = cmp.Or(l.WriteTimeout, def.WriteTimeout)
	return l
}

const defaultShutdownWriteTimeout = 5 * time.Second

// Server defines parameters for running an LDAP server.
// The zero value for Server is a valid configuration.
//
// Server handles TLS transparently: If an accepted connection implements
// ConnectionState() tls.ConnectionState (such as [*tls.Conn]), the server
// records its TLS state for [ServerSession.TLSConnectionState]. If the
// connection implements HandshakeContext(context.Context) error, the handshake
// is completed under [Limits.ReadTimeout] before the session is initialized.
// Custom TLS wrappers without HandshakeContext must complete the handshake
// before returning from Accept.
//
// Malformed messages, message ID 0, and duplicate in-flight message IDs
// automatically disconnect the session with a [ResultProtocolError].
type Server struct {
	// Addr optionally specifies the TCP address for the server to listen on, in
	// the form "host:port". If empty, ":389" is used by [Server.ListenAndServe]
	// and ":636" is used by [Server.ListenAndServeTLS].
	//
	// See net.Dial for details of the address format.
	Addr string

	// Handler handles incoming LDAP messages.
	// If it is nil, an empty [*ServeMux] is used.
	Handler Handler

	// DisableProtocolDefaults disables the automatic [ProtocolDefaults]
	// middleware around [Server.Handler]. Set this to true to handle all raw
	// protocol messages directly.
	DisableProtocolDefaults bool

	// TLSConfig optionally provides a TLS configuration for [Server.ServeTLS],
	// [Server.ListenAndServeTLS], and StartTLS in [ProtocolDefaults].
	//
	// After the server starts, callers must not modify TLSConfig except
	// through concurrent-safe methods such as [tls.Config.SetSessionTicketKeys].
	// StartTLS requires certificates to be provided in TLSConfig itself.
	// [Server.ServeTLS] and [Server.ListenAndServeTLS] clone TLSConfig only
	// when loading certFile and keyFile.
	TLSConfig *tls.Config

	// Synchronous marks messages that must be handled on the session's read
	// loop. These messages pause reads of further messages until the handler
	// returns. [BindRequest], [UnbindRequest], [AbandonRequest], and StartTLS
	// are always synchronous.
	//
	// Note that Synchronous does not enforce exclusivity: Other requests may
	// still be running when a synchronous request starts. Handlers can use
	// [SessionFromContext] to inspect the [*ServerSession] for running
	// requests.
	Synchronous func(msg Message) bool

	// SessionLimits optionally returns per-session resource limits and
	// timeouts. It is called frequently on active sessions, so implementations
	// should be fast. If nil, [DefaultLimits] is used.
	SessionLimits func(s *ServerSession) Limits

	// BaseContext optionally specifies a function that returns the base context
	// for incoming sessions on this server. The provided Listener is the
	// specific Listener that's about to start accepting requests. If nil,
	// [context.Background] is used. BaseContext must return a non-nil context.
	BaseContext func(net.Listener) context.Context

	// SessionContext optionally specifies a function that modifies the context
	// used for a new session. The provided ctx is derived from BaseContext,
	// carries the [*Server], and is canceled when the session closes.
	// SessionContext must return a non-nil context.
	SessionContext func(ctx context.Context, s *ServerSession) context.Context

	// ErrorLog specifies an optional logger for server errors, failed TLS
	// handshakes, and recovered handler panics. If nil, [slog.Default] is used.
	ErrorLog *slog.Logger

	inShutdown atomic.Bool

	mu            sync.Mutex
	listeners     map[*onceCloseListener]struct{}
	sessions      map[*ServerSession]struct{}
	sessionsEmpty chan struct{}
	onShutdown    []func()
}

// ListenAndServe listens on the TCP network address s.Addr and then calls
// [Server.Serve] to handle incoming sessions.
//
// If s.Addr is blank, ":389" is used.
//
// ListenAndServe always returns a non-nil error. After [Server.Shutdown] or
// [Server.Close], the returned error is [ErrServerClosed].
func (s *Server) ListenAndServe() error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	addr := cmp.Or(s.Addr, ":389")
	ln, err := net.Listen("tcp", addr) //nolint:noctx // ListenAndServe mirrors net/http.Server and has no context.
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// ListenAndServeTLS listens on the TCP network address s.Addr and then calls
// [Server.ServeTLS] to handle incoming TLS sessions.
//
// If s.Addr is blank, ":636" is used.
//
// ListenAndServeTLS always returns a non-nil error. After [Server.Shutdown] or
// [Server.Close], the returned error is [ErrServerClosed].
func (s *Server) ListenAndServeTLS(certFile, keyFile string) error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	addr := cmp.Or(s.Addr, ":636")
	ln, err := net.Listen("tcp", addr) //nolint:noctx // ListenAndServeTLS mirrors net/http.Server and has no context.
	if err != nil {
		return err
	}
	defer ln.Close()
	return s.ServeTLS(ln, certFile, keyFile)
}

// ServeTLS accepts incoming TLS connections on l, creating a new service
// goroutine for each. If certFile and keyFile are empty, certificates must be
// provided via [Server.TLSConfig].
//
// ServeTLS always returns a non-nil error. After [Server.Shutdown] or
// [Server.Close], the returned error is [ErrServerClosed].
func (s *Server) ServeTLS(l net.Listener, certFile, keyFile string) error {
	if s.inShutdown.Load() {
		return ErrServerClosed
	}
	cfg := s.TLSConfig
	if !tlsConfigHasCert(cfg) || certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return err
		}
		if cfg != nil {
			cfg = cfg.Clone()
		} else {
			cfg = new(tls.Config)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return s.Serve(tls.NewListener(l, cfg))
}

// tlsConfigHasCert reports whether cfg provides a server certificate source.
func tlsConfigHasCert(cfg *tls.Config) bool {
	return cfg != nil && (len(cfg.Certificates) > 0 || cfg.GetCertificate != nil || cfg.GetConfigForClient != nil)
}

// Serve accepts incoming connections on l, creating a new service goroutine for
// each.
//
// Serve always returns a non-nil error and closes l. After [Server.Shutdown] or
// [Server.Close], the returned error is [ErrServerClosed].
func (s *Server) Serve(l net.Listener) error {
	ln := &onceCloseListener{Listener: l}
	defer ln.Close()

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
				tempDelay = min(cmp.Or(tempDelay*2, 5*time.Millisecond), time.Second)
				s.logger().ErrorContext(baseCtx, "ldap: accept error; retrying",
					"err", err,
					"delay", tempDelay,
				)
				time.Sleep(tempDelay)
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
		go func() {
			defer s.untrackSession(sess)
			sess.serve()
		}()
	}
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

// RegisterOnShutdown registers a function to call on [Server.Shutdown]. Each
// function runs in its own goroutine; Shutdown does not wait for it to return.
// RegisterOnShutdown panics if f is nil.
func (s *Server) RegisterOnShutdown(f func()) {
	if f == nil {
		panic("ldap: nil shutdown callback")
	}
	s.mu.Lock()
	s.onShutdown = append(s.onShutdown, f)
	s.mu.Unlock()
}

// Shutdown gracefully shuts down the server without interrupting active
// requests. It closes all open listeners, stops reading new requests on active
// sessions, waits for in-flight requests to complete, sends each session a
// Notice of Disconnection with [ResultUnavailable], and closes the connection.
//
// When Shutdown is called, [Serve], [ServeTLS], [ListenAndServe], and
// [ListenAndServeTLS] immediately return [ErrServerClosed]. Make sure the
// program doesn't exit and waits instead for Shutdown to return.
//
// Shutdown returns any error from closing listeners, or ctx's error if ctx
// expires before all sessions close. Once Shutdown is called, the server
// cannot be reused.
func (s *Server) Shutdown(ctx context.Context) error {
	s.inShutdown.Store(true)

	s.mu.Lock()
	lnErr := s.closeListenersLocked()
	hooks := s.onShutdown
	s.onShutdown = nil
	sessions := slices.Collect(maps.Keys(s.sessions))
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
// Notice of Disconnection or waiting for in-flight requests. For a graceful
// shutdown, use [Server.Shutdown].
//
// Close returns any error returned from closing the [Server]'s underlying
// Listener(s).
func (s *Server) Close() error {
	s.inShutdown.Store(true)

	s.mu.Lock()
	lnErr := s.closeListenersLocked()
	sessions := slices.Collect(maps.Keys(s.sessions))
	s.mu.Unlock()

	for _, sess := range sessions {
		_ = sess.Close()
	}
	return lnErr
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
func (s *Server) trackSession(sess *ServerSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inShutdown.Load() {
		return false
	}
	if s.sessions == nil {
		s.sessions = make(map[*ServerSession]struct{})
	}
	s.sessions[sess] = struct{}{}
	return true
}

// untrackSession removes sess from the active session set and wakes any
// Shutdown waiters once no sessions remain.
func (s *Server) untrackSession(sess *ServerSession) {
	s.mu.Lock()
	delete(s.sessions, sess)
	if len(s.sessions) == 0 && s.sessionsEmpty != nil {
		close(s.sessionsEmpty)
		s.sessionsEmpty = nil
	}
	s.mu.Unlock()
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
	return cmp.Or(s.ErrorLog, slog.Default())
}

// sessionState tracks the lifecycle state of a [ServerSession]. The lifecycle
// goes through the following states monotonically:
//
//	sessionOpen
//	sessionDraining
//	sessionClosed
//
// Note that the session state is independent of its [readPhase]. Although
// conceptually the [readPhase] are sub-states of [sessionOpen], in practice
// there can be overlap into the draining state.
type sessionState uint8

const (
	sessionOpen sessionState = iota
	sessionDraining
	sessionClosed
)

// readPhase tracks the current activity of the session's read loop.
//
//   - [phaseActive] indicates that the read loop is doing processing in between
//     messages. This phase is usually only very short.
//   - [phaseWaiting] indicates that the read loop is waiting for bytes to
//     arrive.
//   - [phaseSync] indicates that a synchronous handler is currently running. No
//     bytes are read in this phase.
type readPhase uint8

const (
	phaseActive readPhase = iota
	phaseWaiting
	phaseSync
)

// sessionRequestState tracks the lifecycle of a [sessionRequest].
type sessionRequestState uint8

const (
	sessionReqActive sessionRequestState = iota
	sessionReqCanceling
	sessionReqAbandoned
	sessionReqResponded
	sessionReqFinished
)

// checkWritable returns an error if s can no longer accept responses.
func (s sessionRequestState) checkWritable() error {
	switch s {
	case sessionReqActive, sessionReqCanceling:
		return nil
	case sessionReqAbandoned:
		return ErrRequestAbandoned
	default:
		return errors.New("ldap: request already completed")
	}
}

// sessionRequest tracks the lifecycle of a single dispatched request and
// implements [ResponseWriter] for it.
type sessionRequest struct {
	sess      *ServerSession
	id        MessageID
	cancelCtx context.CancelCauseFunc

	// Guarded by sess.mu.
	state      sessionRequestState
	cancelable bool                             // is this request cancelable (RFC 3909)
	canceled   bool                             // a final response with ResultCanceled was written
	done       chan struct{}                    // closed once on final write, abandon, or finish
	upgrade    func(net.Conn) (net.Conn, error) // scheduled via UpgradeAfterResponse
}

// signalDoneLocked closes r.done if a [ServerSession.Cancel] waiter is
// attached. Callers must hold r.sess.mu.
func (r *sessionRequest) signalDoneLocked() {
	if r.done != nil {
		close(r.done)
		r.done = nil
	}
}

// WriteResponse implements [ResponseWriter].
func (r *sessionRequest) WriteResponse(resp ResponseOp, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil response")
	}

	s := r.sess
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	code, final := resp.finalResponse()

	var prevState sessionRequestState
	var wasInFlight bool
	s.mu.Lock()
	if err := r.state.checkWritable(); err != nil {
		s.mu.Unlock()
		return err
	}
	if final {
		prevState = r.state
		r.state = sessionReqResponded
		if s.inflight[r.id] == r {
			delete(s.inflight, r.id)
			wasInFlight = true
		}
	}
	s.mu.Unlock()

	err := s.writeMessageLocked(Message{
		ID:       r.id,
		Op:       resp,
		Controls: controls,
	})
	if !final {
		return err
	}

	s.mu.Lock()
	if _, ok := errors.AsType[*EncodeError](err); ok {
		// encode error, no bytes were written so we roll back the request state
		if r.state == sessionReqResponded {
			r.state = prevState
			if wasInFlight && s.inflight[r.id] == nil {
				s.inflight[r.id] = r
			}
		}
		s.mu.Unlock()
		return err
	}
	// transport error or success, consider the request finished
	var upgrade func(net.Conn) (net.Conn, error)
	if err == nil {
		r.canceled = code == ResultCanceled
		if code == ResultSuccess {
			upgrade = r.upgrade
		}
	}
	r.upgrade = nil
	r.signalDoneLocked()
	s.mu.Unlock()

	if upgrade != nil {
		if upgradeErr := s.upgradeLocked(upgrade); upgradeErr != nil {
			s.server.logger().ErrorContext(s.ctx, "ldap: session upgrade failed",
				"remote", s.remoteAddr,
				"messageID", r.id,
				"err", upgradeErr,
			)
			_ = s.Close()
			return upgradeErr
		}
	}
	return err
}

var (
	errSessionDraining = errors.New("ldap: session draining")

	// aLongTimeAgo is a non-zero time far in the past, used to abort a pending
	// Peek during graceful Shutdown without closing the connection.
	aLongTimeAgo = time.Unix(1, 0)
)

// ServerSession holds the server state and transport of an active LDAP session.
// All exported methods on ServerSession are safe for concurrent use.
type ServerSession struct {
	server     *Server
	localAddr  net.Addr
	remoteAddr net.Addr
	ctx        context.Context //nolint:containedctx // Session owns a lifecycle context derived from BaseContext.
	cancel     context.CancelCauseFunc

	// Lock ordering: writeMu must be acquired before mu when both are held.
	writeMu sync.Mutex
	conn    Conn // writes are guarded by writeMu

	// session state, guarded by mu
	mu        sync.Mutex
	state     sessionState
	phase     readPhase
	tlsState  *tls.ConnectionState
	hsCancel  context.CancelCauseFunc
	peek      *peekConn // swapped only under both writeMu and mu
	authzID   AuthzID
	saslMech  string
	saslState any
	inflight  map[MessageID]*sessionRequest
	handlers  waitCounter
}

// newSession initializes a [ServerSession] over rawConn.
func (s *Server) newSession(parent context.Context, rawConn net.Conn) *ServerSession {
	ctx, cancel := context.WithCancelCause(parent)
	pc := &peekConn{Conn: rawConn}
	sess := &ServerSession{
		server:     s,
		localAddr:  rawConn.LocalAddr(),
		remoteAddr: rawConn.RemoteAddr(),
		cancel:     cancel,
		peek:       pc,
		inflight:   make(map[MessageID]*sessionRequest),
	}
	sess.conn.reset(pc)
	sess.ctx = context.WithValue(ctx, sessionContextKey, sess)
	return sess
}

// tlsHandshake ensures any TLS connection c has completed its handshake and
// returns its connection state. If abortOnDrain is true, graceful shutdown
// cancels an in-progress handshake.
func (s *ServerSession) tlsHandshake(c net.Conn, abortOnDrain bool) (tls.ConnectionState, bool, error) {
	cs, hasCS := c.(interface{ ConnectionState() tls.ConnectionState })
	if hasCS {
		if st := cs.ConnectionState(); st.HandshakeComplete {
			return st, true, nil
		}
	}
	hc, ok := c.(interface {
		HandshakeContext(ctx context.Context) error
	})
	if !ok {
		return tls.ConnectionState{}, false, nil
	}

	hsCtx := s.ctx
	rt := s.server.sessionLimits(s).ReadTimeout
	if abortOnDrain {
		var hsCancel context.CancelCauseFunc
		hsCtx, hsCancel = context.WithCancelCause(hsCtx)
		defer hsCancel(nil)

		s.mu.Lock()
		if s.state != sessionOpen {
			s.mu.Unlock()
			return tls.ConnectionState{}, false, errSessionDraining
		}
		s.hsCancel = hsCancel
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.hsCancel = nil
			s.mu.Unlock()
		}()
	}
	if rt > 0 {
		var timeoutCancel context.CancelFunc
		hsCtx, timeoutCancel = context.WithTimeout(hsCtx, rt)
		defer timeoutCancel()
	}

	if err := hc.HandshakeContext(hsCtx); err != nil {
		if errors.Is(err, context.Canceled) {
			err = cmp.Or(context.Cause(hsCtx), err)
		}
		return tls.ConnectionState{}, false, err
	}
	if hasCS {
		if st := cs.ConnectionState(); st.HandshakeComplete {
			return st, true, nil
		}
	}
	return tls.ConnectionState{}, false, nil
}

// serve runs the full lifecycle of the session. It's intended to be run as a
// dedicated goroutine.
func (s *ServerSession) serve() {
	ctx := s.ctx
	defer func() {
		if r := recover(); r != nil {
			s.server.logger().ErrorContext(ctx, "ldap: panic serving session",
				"remote", s.remoteAddr,
				"panic", r,
				"stack", string(debug.Stack()),
			)
		}
		_ = s.Close()
		s.drainHandlers()
	}()

	tlsState, hasTLS, err := s.tlsHandshake(s.peek.Conn, true)
	if err != nil {
		if !errors.Is(err, errSessionDraining) {
			s.server.logger().ErrorContext(ctx, "ldap: TLS handshake failed",
				"remote", s.remoteAddr,
				"err", err,
			)
		}
		return
	}
	if hasTLS {
		s.mu.Lock()
		s.tlsState = &tlsState
		s.mu.Unlock()
	}

	if s.server.SessionContext != nil {
		next := s.server.SessionContext(ctx, s)
		if next == nil {
			panic("ldap: SessionContext returned a nil context")
		}
		ctx = next
	}

	for {
		msg, limits, err := s.readMessage()
		if err != nil {
			if errors.Is(err, errSessionDraining) {
				s.drainHandlers()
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
		switch {
		case s.state == sessionClosed:
			s.mu.Unlock()
			return
		case s.inflight[msg.ID] != nil:
			s.mu.Unlock()
			_ = s.Disconnect(ResultProtocolError, "duplicate message ID")
			return
		case !synchronous && limits.MaxPending > 0 && len(s.inflight) >= limits.MaxPending:
			s.mu.Unlock()
			_ = s.Disconnect(ResultUnavailable, "too many pending requests")
			return
		}

		cancelable := !synchronous
		if ext, ok := msg.Op.(*ExtendedRequest); ok && ext.Name == OIDCancel {
			cancelable = false
		}

		reqCtx, reqCancel := context.WithCancelCause(ctx)
		req := &sessionRequest{sess: s, id: msg.ID, cancelCtx: reqCancel, cancelable: cancelable}
		if synchronous {
			switch msg.Op.(type) {
			case *UnbindRequest, *AbandonRequest:
				// Let UpgradeAfterResponse panic for requests without a response
			default:
				reqCtx = context.WithValue(reqCtx, syncRequestContextKey, req)
			}
			s.phase = phaseSync
			s.mu.Unlock()
			s.invokeHandler(reqCtx, req, msg)
			s.mu.Lock()
			s.phase = phaseActive
			s.mu.Unlock()
		} else {
			s.startHandlerLocked(reqCtx, req, msg)
			s.mu.Unlock()
		}
	}
}

// readMessage waits for and decodes the next message from the session
// connection, returning the message along with the session limits sampled when
// it arrived. If an error occurs or the limits are violated, it sends a Notice
// of Disconnection and closes the session.
func (s *ServerSession) readMessage() (Message, Limits, error) {
	s.mu.Lock()
	switch s.state {
	case sessionDraining:
		s.mu.Unlock()
		return Message{}, Limits{}, errSessionDraining
	case sessionClosed:
		s.mu.Unlock()
		return Message{}, Limits{}, ErrSessionClosed
	}
	pc := s.peek
	s.phase = phaseWaiting
	idle := s.handlers.isEmpty()
	s.mu.Unlock()

	if idle {
		s.armIdleDeadline()
	}

	// blocks until a byte has arrived or the connection is closed
	err := pc.Peek()

	s.mu.Lock()
	s.phase = phaseActive
	draining := s.state == sessionDraining
	s.mu.Unlock()

	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if draining {
				return Message{}, Limits{}, errSessionDraining
			}
			_ = s.Disconnect(ResultUnavailable, "idle timeout")
		}
		return Message{}, Limits{}, err
	}

	limits := s.server.sessionLimits(s)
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
		return Message{}, Limits{}, err
	}
	return msg, limits, nil
}

// armIdleDeadline updates the read deadline to the session's current
// IdleTimeout if the session is currently idle.
func (s *ServerSession) armIdleDeadline() {
	timeout := s.server.sessionLimits(s).IdleTimeout
	if timeout <= 0 {
		return
	}
	s.mu.Lock()
	if s.state == sessionOpen && s.phase == phaseWaiting && s.handlers.isEmpty() {
		_ = s.peek.SetReadDeadline(time.Now().Add(timeout))
	}
	s.mu.Unlock()
}

// startHandlerLocked registers req and runs its handler in a new goroutine.
// Callers must hold s.mu.
func (s *ServerSession) startHandlerLocked(ctx context.Context, req *sessionRequest, msg Message) {
	s.inflight[req.id] = req
	s.handlers.add()
	go func() {
		defer s.finishHandler(req)
		s.invokeHandler(ctx, req, msg)
	}()
}

// invokeHandler runs the server handler for a single request. If the handler
// panics, the session is closed.
func (s *ServerSession) invokeHandler(ctx context.Context, req *sessionRequest, msg Message) {
	defer func() {
		s.mu.Lock()
		req.state = sessionReqFinished
		s.mu.Unlock()
		if r := recover(); r != nil {
			s.server.logger().ErrorContext(ctx, "ldap: panic serving request",
				"remote", s.remoteAddr,
				"messageID", msg.ID,
				"panic", r,
				"stack", string(debug.Stack()),
			)
			_ = s.Close()
		}
		req.cancelCtx(nil)
	}()

	h := s.server.Handler
	if h == nil {
		h = &emptyMux
	}
	if s.server.DisableProtocolDefaults {
		h.ServeLDAP(ctx, req, msg)
	} else {
		protocolHandler{next: h}.ServeLDAP(ctx, req, msg)
	}
}

// finishHandler removes req from the in-flight table if it is still present,
// decrements the active handler count, wakes waiters, and arms the idle
// deadline if the session is now idle.
func (s *ServerSession) finishHandler(req *sessionRequest) {
	s.mu.Lock()
	if s.inflight[req.id] == req {
		delete(s.inflight, req.id)
	}
	req.signalDoneLocked()
	idle := s.handlers.done() && s.state == sessionOpen && s.phase == phaseWaiting
	s.mu.Unlock()

	if idle {
		s.armIdleDeadline()
	}
}

// drainHandlers blocks until all running asynchronous request handlers return.
func (s *ServerSession) drainHandlers() {
	s.mu.Lock()
	ch := s.handlers.doneChan()
	s.mu.Unlock()
	if ch != nil {
		<-ch
	}
}

// writeMessageLocked writes msg using the session's WriteTimeout. During
// graceful shutdown, a fallback write deadline is applied if WriteTimeout is
// non-positive. Callers must hold s.writeMu.
func (s *ServerSession) writeMessageLocked(msg Message) error {
	s.mu.Lock()
	state := s.state
	s.mu.Unlock()
	if state == sessionClosed {
		return ErrSessionClosed
	}

	wt := s.server.sessionLimits(s).WriteTimeout
	if wt <= 0 && state == sessionDraining {
		wt = defaultShutdownWriteTimeout
	}
	if wt > 0 {
		_ = s.peek.SetWriteDeadline(time.Now().Add(wt))
		defer func() { _ = s.peek.SetWriteDeadline(time.Time{}) }()
	}
	return s.conn.WriteMessage(msg)
}

// beginShutdown stops the read loop from accepting further messages once the
// current message has been fully read. Any pending TLS handshake is aborted.
func (s *ServerSession) beginShutdown() {
	s.mu.Lock()
	var hsCancel context.CancelCauseFunc
	if s.state == sessionOpen {
		s.state = sessionDraining
		if s.phase == phaseWaiting {
			// let a waiting read immediately time out
			_ = s.peek.SetReadDeadline(aLongTimeAgo)
		}
		hsCancel = s.hsCancel
	}
	s.mu.Unlock()
	if hsCancel != nil {
		hsCancel(errSessionDraining)
	}
}

// LocalAddr returns the local network address of the session.
func (s *ServerSession) LocalAddr() net.Addr {
	return s.localAddr
}

// RemoteAddr returns the remote network address of the session.
func (s *ServerSession) RemoteAddr() net.Addr {
	return s.remoteAddr
}

// TLSConnectionState returns the active TLS connection state of the session.
// It returns false if TLS is not active.
func (s *ServerSession) TLSConnectionState() (tls.ConnectionState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tlsState == nil {
		return tls.ConnectionState{}, false
	}
	return *s.tlsState, true
}

// AuthzID returns the current authorization identity of the session.
func (s *ServerSession) AuthzID() AuthzID {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authzID
}

// SetAuthzID sets the authorization identity of the session. Callers should
// only update the identity during [Server.SessionContext] or synchronous
// requests (such as [BindRequest]) so concurrent request handlers observe a
// stable identity.
func (s *ServerSession) SetAuthzID(id AuthzID) {
	s.mu.Lock()
	s.authzID = id
	s.mu.Unlock()
}

// SASLState returns the in-progress SASL bind mechanism name and state, or
// ("", nil) if no multi-step SASL bind is in progress.
func (s *ServerSession) SASLState() (mechanism string, state any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saslMech, s.saslState
}

// SetSASLState records or clears the in-progress SASL bind state for s. Closing
// the session also clears the state. Callers should only call SetSASLState
// during a synchronous [BindRequest] and are responsible for releasing any
// resources held by state.
func (s *ServerSession) SetSASLState(mechanism string, state any) {
	s.mu.Lock()
	if mechanism == "" || state == nil || s.state == sessionClosed {
		s.saslMech = ""
		s.saslState = nil
	} else {
		s.saslMech = mechanism
		s.saslState = state
	}
	s.mu.Unlock()
}

// InFlight returns the number of asynchronous requests currently in progress
// on the session.
func (s *ServerSession) InFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.inflight)
}

// Abandon cancels the context of the asynchronous in-flight request with
// messageID and prevents it from writing further responses. If no matching
// request is in progress, or the request cannot be abandoned, Abandon does
// nothing. Synchronous requests cannot be abandoned.
func (s *ServerSession) Abandon(messageID MessageID) {
	s.mu.Lock()
	req := s.inflight[messageID]
	var cancel context.CancelCauseFunc
	if req != nil && req.cancelable && (req.state == sessionReqActive || req.state == sessionReqCanceling) {
		req.state = sessionReqAbandoned
		req.signalDoneLocked()
		cancel = req.cancelCtx
	}
	s.mu.Unlock()

	if cancel != nil {
		cancel(ErrRequestAbandoned)
	}
}

// AbandonAll cancels all abandonable asynchronous requests currently in
// progress on the session and prevents them from writing further responses. See
// [ServerSession.Abandon] for details.
func (s *ServerSession) AbandonAll() {
	s.mu.Lock()
	cancels := make([]context.CancelCauseFunc, 0, len(s.inflight))
	for _, req := range s.inflight {
		if req.cancelable && (req.state == sessionReqActive || req.state == sessionReqCanceling) {
			req.state = sessionReqAbandoned
			req.signalDoneLocked()
			cancels = append(cancels, req.cancelCtx)
		}
	}
	s.mu.Unlock()

	for _, cancel := range cancels {
		cancel(ErrRequestAbandoned)
	}
}

// Cancel requests cancellation of the asynchronous in-flight request with
// messageID (RFC 3909) and waits until that request writes its final response
// or finishes (or ctx is done or the session closes).
//
// Cancel returns nil if the target responded with [ResultCanceled] or an
// [*Error] with [ResultNoSuchOperation], [ResultCannotCancel], or
// [ResultTooLate] otherwise. If cancellation is already in progress for
// messageID, Cancel returns [ResultTooLate] immediately. If ctx expires while
// waiting, the target request remains canceled and ctx.Err() is returned.
func (s *ServerSession) Cancel(ctx context.Context, messageID MessageID) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	req := s.inflight[messageID]
	if req == nil {
		s.mu.Unlock()
		return &Error{Code: ResultNoSuchOperation}
	}
	if !req.cancelable {
		s.mu.Unlock()
		return &Error{Code: ResultCannotCancel}
	}
	if req.state != sessionReqActive {
		s.mu.Unlock()
		return &Error{Code: ResultTooLate}
	}
	req.state = sessionReqCanceling
	done := make(chan struct{})
	req.done = done
	cancel := req.cancelCtx
	s.mu.Unlock()

	cancel(ErrRequestCanceled)

	select {
	case <-done:
	case <-s.ctx.Done():
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	}

	s.mu.Lock()
	closed := s.state == sessionClosed
	canceled := req.canceled
	s.mu.Unlock()

	if canceled {
		return nil
	}
	if closed {
		return ErrSessionClosed
	}
	return &Error{Code: ResultTooLate}
}

// WaitHandlers blocks until all running asynchronous request handlers return,
// ctx is done, or the session closes. It must be called during a synchronous
// request.
func (s *ServerSession) WaitHandlers(ctx context.Context) error {
	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.phase != phaseSync {
		s.mu.Unlock()
		return errors.New("ldap: wait requires synchronous request")
	}
	ch := s.handlers.doneChan()
	s.mu.Unlock()
	if ch == nil {
		return nil
	}

	select {
	case <-ch:
		return nil
	case <-s.ctx.Done():
		return ErrSessionClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// UpgradeAfterResponse schedules fn to replace the underlying [net.Conn]
// immediately after the next final [ResultSuccess] response is sent. If the
// upgrade fails, the session is closed and [ResponseWriter.WriteResponse]
// returns the error. UpgradeAfterResponse is only valid inside a request
// handler for a [Server.Synchronous] request.
//
// fn receives the session's current connection, which may already wrap an
// earlier security layer. Per RFC 4513 section 5.2.1.4, a subsequent SASL
// security layer replaces any earlier SASL layer rather than stacking on it, so
// fn must unwrap an earlier SASL wrapper itself if needed.
//
// If fn returns a TLS connection whose handshake is not complete, the handshake
// is completed under [Limits.ReadTimeout] and its state is recorded for
// [ServerSession.TLSConnectionState]. Custom TLS wrappers must complete the
// handshake before returning from fn.
//
// UpgradeAfterResponse does nothing if the session is already closed. It panics
// if fn is nil, if ctx does not belong to a valid request on s, if the final
// response has already been written, or if another upgrade is already
// scheduled.
//
// Note that synchronous requests are not guaranteed to be exclusive. There may
// still be in-flight requests when the handler is called. To perform a
// connection upgrade, call [ServerSession.WaitHandlers] first to ensure no
// other handlers are running.
func (s *ServerSession) UpgradeAfterResponse(ctx context.Context, fn func(net.Conn) (net.Conn, error)) {
	if fn == nil {
		panic("ldap: nil upgrade function")
	}
	req, ok := ctx.Value(syncRequestContextKey).(*sessionRequest)
	if !ok || req == nil {
		panic("ldap: upgrade requires synchronous request")
	}
	if req.sess != s {
		panic("ldap: request does not belong to session")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == sessionClosed {
		return
	}
	if req.state != sessionReqActive {
		panic("ldap: response already written")
	}
	if req.upgrade != nil {
		panic("ldap: upgrade already scheduled")
	}
	req.upgrade = fn
}

// upgradeLocked replaces the underlying [net.Conn] using fn. Callers must hold
// s.writeMu.
func (s *ServerSession) upgradeLocked(fn func(net.Conn) (net.Conn, error)) error {
	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return ErrSessionClosed
	}
	if s.phase != phaseSync {
		s.mu.Unlock()
		return errors.New("ldap: upgrade requires synchronous request")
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

	tlsState, hasTLS, err := s.tlsHandshake(upgraded, false)
	if err != nil {
		_ = upgraded.Close()
		_ = s.Close()
		return err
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
	if hasTLS {
		s.tlsState = &tlsState
	}
	s.mu.Unlock()
	return nil
}

// Notify sends an unsolicited notification with message ID 0 (RFC 4511,
// section 4.4).
func (s *ServerSession) Notify(resp *ExtendedResponse, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil notification")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.writeMessageLocked(Message{
		ID:       0,
		Op:       resp,
		Controls: controls,
	})
}

// Disconnect sends a Notice of Disconnection (RFC 4511, section 4.4.1) with
// code and diagnostic message, then closes the session. Calling Disconnect on a
// closed session has no effect and returns [ErrSessionClosed].
func (s *ServerSession) Disconnect(code ResultCode, message string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	writeErr := s.writeMessageLocked(Message{
		ID: 0,
		Op: &ExtendedResponse{
			Code:              code,
			DiagnosticMessage: message,
			Name:              OIDNoticeOfDisconnection,
		},
	})
	closeErr := s.Close()
	return cmp.Or(writeErr, closeErr)
}

// Close closes the underlying connection and cancels the session context.
// Calling Close more than once has no effect and returns nil.
func (s *ServerSession) Close() error {
	s.mu.Lock()
	if s.state == sessionClosed {
		s.mu.Unlock()
		return nil
	}
	s.state = sessionClosed
	s.saslMech = ""
	s.saslState = nil
	s.mu.Unlock()

	s.cancel(ErrSessionClosed)
	return s.conn.Close()
}

// peekConn wraps a [net.Conn] with a single-byte peek buffer so the server
// knows if a read blocks between messages or within a message.
//
// peekConn intentionally does not implement [io.ByteReader] so [tlv.Decoder]
// keeps its TLV-bounded buffering.
type peekConn struct {
	net.Conn
	hasByte bool
	b       [1]byte
}

// Peek blocks until at least one byte is available from the underlying
// connection, buffering that single byte for the next Read call.
func (p *peekConn) Peek() error {
	if p.hasByte {
		return nil
	}
	n, err := p.Conn.Read(p.b[:])
	if n == 1 {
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
		dst[0] = p.b[0]
		p.hasByte = false
		return 1, nil
	}
	return p.Conn.Read(dst)
}
