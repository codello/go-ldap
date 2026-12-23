package ldap

import (
	"context"
	"log/slog"
	"net"
)

// Handler responds to an LDAP [Message].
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
type ResponseWriter interface {
	// SendResponse writes resp with optional controls using the request's
	// message ID. If the request has been abandoned, SendResponse writes
	// nothing and returns [ErrRequestAbandoned].
	SendResponse(resp Response, controls ...Control) error
}

// Server defines parameters for running an LDAP server. The zero value for
// Server is a valid configuration.
type Server struct {
	// Handler handles incoming LDAP messages.
	// If nil, a default handler responds with [ResultUnwillingToPerform] to
	// requests that expect a response, and [ResultProtocolError] to extended
	// requests.
	Handler Handler

	// Synchronous reports whether msg must be handled synchronously on the
	// session's read loop. While a synchronous message is handled, the server
	// stops reading new messages from the session until the handler returns.
	// If nil, [BindRequest] and StartTLS ([ExtendedRequest] with [OIDStartTLS])
	// are handled synchronously.
	Synchronous func(msg Message) bool

	// BaseContext optionally specifies a function that returns the base context
	// for incoming sessions on this server. If nil, [context.Background] is
	// used.
	BaseContext func(net.Listener) context.Context

	// SessionContext optionally specifies a function that modifies the context
	// used for a new session. The provided ctx is derived from BaseContext and
	// carries the [*Session] and [*Server].
	SessionContext func(ctx context.Context, s *Session) context.Context

	// ErrorLog specifies an optional logger for server errors and recovered
	// handler panics. If nil, [slog.Default] is used.
	ErrorLog *slog.Logger
}

// Serve accepts incoming connections on l and serves each in its own goroutine.
// Serve always returns a non-nil error.
func (s *Server) Serve(l net.Listener) error {
	baseCtx := context.Background()
	if s.BaseContext != nil {
		baseCtx = s.BaseContext(l)
		if baseCtx == nil {
			panic("ldap: BaseContext returned a nil context")
		}
	}
	baseCtx = context.WithValue(baseCtx, serverContextKey, s)

	for {
		rawConn, err := l.Accept()
		if err != nil {
			return err
		}
		sess := s.newSession(baseCtx, rawConn)
		go sess.serve()
	}
}

// newSession initializes a [Session] owned by s over rawConn.
func (s *Server) newSession(parent context.Context, rawConn net.Conn) *Session {
	ctx, cancel := context.WithCancel(parent)
	sess := &Session{
		server:     s,
		localAddr:  rawConn.LocalAddr(),
		remoteAddr: rawConn.RemoteAddr(),
		ctx:        ctx,
		cancel:     cancel,
		conn:       NewConn(rawConn),
		inflight:   make(map[MessageID]*inflightRequest),
	}
	sess.setTLSStateFromConn(rawConn)
	return sess
}

// isSynchronous reports whether msg must be handled synchronously on s.
func (s *Server) isSynchronous(msg Message) bool {
	if s.Synchronous != nil {
		return s.Synchronous(msg)
	}
	switch op := msg.Op.(type) {
	case *BindRequest:
		return true
	case *ExtendedRequest:
		return op.Name == OIDStartTLS
	default:
		return false
	}
}

// logger returns s.ErrorLog, falling back to [slog.Default].
func (s *Server) logger() *slog.Logger {
	if s.ErrorLog != nil {
		return s.ErrorLog
	}
	return slog.Default()
}

// defaultHandler is used when [Server.Handler] is nil.
type defaultHandler struct{}

func (defaultHandler) ServeLDAP(_ context.Context, w ResponseWriter, msg Message) {
	res := Result{Code: ResultUnwillingToPerform}
	switch msg.Op.(type) {
	case *BindRequest:
		_ = w.SendResponse(&BindResponse{Result: res})
	case *SearchRequest:
		_ = w.SendResponse(&SearchResultDone{Result: res})
	case *ModifyRequest:
		_ = w.SendResponse(&ModifyResponse{Result: res})
	case *AddRequest:
		_ = w.SendResponse(&AddResponse{Result: res})
	case DelRequest:
		_ = w.SendResponse(&DelResponse{Result: res})
	case *ModifyDNRequest:
		_ = w.SendResponse(&ModifyDNResponse{Result: res})
	case *CompareRequest:
		_ = w.SendResponse(&CompareResponse{Result: res})
	case *ExtendedRequest:
		_ = w.SendResponse(&ExtendedResponse{Code: ResultProtocolError})
	}
}
