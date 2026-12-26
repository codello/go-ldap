package ldap

import (
	"context"
	"crypto/tls"
	"net"
)

// ProtocolDefaults returns a [Handler] that enforces RFC 4511 session-level
// protocol behavior before delegating to next:
//
//   - Unknown or non-[Request] operations disconnect the session with
//     [ResultProtocolError] without calling next.
//   - [AbandonRequest] abandons the target request on the session, then calls
//     next.
//   - [UnbindRequest] calls next, then closes the session.
//   - [BindRequest] abandons and waits for all in-flight requests and resets
//     the session authorization identity to anonymous. If the protocol version
//     is not 3, it responds with [ResultProtocolError]; if the authentication
//     choice is unknown, it responds with [ResultAuthMethodNotSupported].
//     Otherwise it calls next.
//   - StartTLS ([ExtendedRequest] with [OIDStartTLS]) is handled without
//     calling next, upgrading the session using [Server.TLSConfig] when
//     configured with certificates and no TLS layer or in-flight requests are
//     active.
//
// If next is nil, unhandled requests receive [ResultUnwillingToPerform]
// ([ResultProtocolError] for extended requests).
func ProtocolDefaults(next Handler) Handler {
	if next == nil {
		next = defaultHandler{}
	}
	return protocolHandler{next: next}
}

type protocolHandler struct {
	next Handler
}

func (p protocolHandler) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	sess := SessionFromContext(ctx)
	if _, ok := msg.Op.(Request); !ok {
		_ = sess.Disconnect(ResultProtocolError, "unexpected protocol operation")
		return
	}

	switch op := msg.Op.(type) {
	case *AbandonRequest:
		sess.Abandon(op.MessageID)
		p.next.ServeLDAP(ctx, w, msg)
	case *UnbindRequest:
		defer sess.Close()
		p.next.ServeLDAP(ctx, w, msg)
	case *BindRequest:
		sess.AbandonAll()
		if err := sess.WaitInFlight(ctx); err != nil {
			return
		}
		sess.SetAuthzID(AuthzID{})
		if op.Version != 3 {
			_ = w.WriteResponse(&BindResponse{
				Code:              ResultProtocolError,
				DiagnosticMessage: "unsupported LDAP version",
			})
			return
		}
		if op.Authentication == nil {
			_ = w.WriteResponse(&BindResponse{
				Code:              ResultAuthMethodNotSupported,
				DiagnosticMessage: "unsupported authentication method",
			})
			return
		}
		p.next.ServeLDAP(ctx, w, msg)
	case *ExtendedRequest:
		if op.Name == OIDStartTLS {
			handleStartTLS(ctx, w, sess, op)
			return
		}
		p.next.ServeLDAP(ctx, w, msg)
	default:
		p.next.ServeLDAP(ctx, w, msg)
	}
}

// handleStartTLS processes an RFC 4511 section 4.14 StartTLS extended request.
func handleStartTLS(ctx context.Context, w ResponseWriter, sess *Session, req *ExtendedRequest) {
	if _, active := sess.TLSConnectionState(); active {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultOperationsError,
			DiagnosticMessage: "TLS already active",
			Name:              OIDStartTLS,
		})
		return
	}
	srv := ServerFromContext(ctx)
	if srv == nil || !tlsConfigHasCert(srv.TLSConfig) {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultProtocolError,
			DiagnosticMessage: "StartTLS not supported",
		})
		return
	}
	if req.Value != nil {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultProtocolError,
			DiagnosticMessage: "StartTLS request must not have a value",
			Name:              OIDStartTLS,
		})
		return
	}
	if sess.InFlight() > 0 {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultOperationsError,
			DiagnosticMessage: "operations in progress",
			Name:              OIDStartTLS,
		})
		return
	}

	if err := w.WriteResponse(&ExtendedResponse{
		Code: ResultSuccess,
		Name: OIDStartTLS,
	}); err != nil {
		return
	}

	if err := sess.Upgrade(func(nc net.Conn) (net.Conn, error) {
		return tls.Server(nc, srv.TLSConfig), nil
	}); err != nil {
		srv.logger().ErrorContext(ctx, "ldap: StartTLS handshake failed",
			"remote", sess.RemoteAddr(),
			"err", err,
		)
	}
}
