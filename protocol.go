package ldap

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
)

// ProtocolDefaults returns a [Handler] that enforces RFC 4511 session-level
// protocol behavior before delegating to next:
//
//   - Unknown or non-[RequestOp] operations disconnect the session with
//     [ResultProtocolError] without calling next.
//   - [AbandonRequest] abandons the target request on the session, then calls
//     next.
//   - [UnbindRequest] calls next, then closes the session.
//   - [BindRequest] abandons and waits for all in-flight requests and resets
//     the session authorization identity to anonymous. It responds with
//     [ResultProtocolError] if the protocol version is not 3, and with
//     [ResultAuthMethodNotSupported] if the authentication choice is unknown
//     or uses an empty SASL mechanism (RFC 4513, section 5.2.1.2). Otherwise
//     it calls next.
//   - In-progress SASL bind state ([ServerSession.SASLState]) is preserved
//     only across consecutive [BindRequest] messages for the same mechanism
//     that respond with [ResultSASLBindInProgress], and is cleared otherwise.
//   - StartTLS ([ExtendedRequest] with [OIDStartTLS]) is handled without
//     calling next, upgrading the session using [Server.TLSConfig] when
//     configured with certificates and no TLS layer, critical controls, or
//     in-flight requests are present.
//
// ProtocolDefaults panics if next is nil.
func ProtocolDefaults(next Handler) Handler {
	if next == nil {
		panic("ldap: nil handler")
	}
	return protocolHandler{next: next}
}

type protocolHandler struct {
	next Handler
}

func (p protocolHandler) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	sess := SessionFromContext(ctx)
	if _, ok := msg.Op.(RequestOp); !ok {
		_ = sess.Disconnect(ResultProtocolError, "unexpected protocol operation")
		return
	}

	switch op := msg.Op.(type) {
	case *AbandonRequest:
		sess.SetSASLState("", nil)
		if CheckCriticalControls(msg.Controls) != nil {
			return
		}
		sess.Abandon(op.MessageID)
		p.next.ServeLDAP(ctx, w, msg)
	case *UnbindRequest:
		sess.SetSASLState("", nil)
		defer sess.Close()
		p.next.ServeLDAP(ctx, w, msg)
	case *BindRequest:
		sess.AbandonAll()
		if err := sess.WaitHandlers(ctx); err != nil {
			return
		}
		sess.SetAuthzID(AuthzID{})
		if op.Version != 3 {
			sess.SetSASLState("", nil)
			_ = w.WriteResponse(&BindResponse{
				Code:              ResultProtocolError,
				DiagnosticMessage: "unsupported LDAP version",
			})
			return
		}
		if op.Authentication == nil {
			sess.SetSASLState("", nil)
			_ = w.WriteResponse(&BindResponse{
				Code:              ResultAuthMethodNotSupported,
				DiagnosticMessage: "unsupported authentication method",
			})
			return
		}
		if creds, ok := op.Authentication.(*SASLCredentials); ok {
			if creds.Mechanism == "" {
				sess.SetSASLState("", nil)
				_ = w.WriteResponse(&BindResponse{
					Code:              ResultAuthMethodNotSupported,
					DiagnosticMessage: "empty SASL mechanism",
				})
				return
			}
			if mech, _ := sess.SASLState(); mech != "" && mech != creds.Mechanism {
				sess.SetSASLState("", nil)
			}
		} else {
			sess.SetSASLState("", nil)
		}
		bw := &bindResponseTracker{ResponseWriter: w}
		p.next.ServeLDAP(ctx, bw, msg)
		if !bw.inProgress {
			sess.SetSASLState("", nil)
		}
	case *ExtendedRequest:
		sess.SetSASLState("", nil)
		if op.Name == OIDStartTLS {
			handleStartTLS(ctx, w, sess, op, msg.Controls)
			return
		}
		p.next.ServeLDAP(ctx, w, msg)
	default:
		sess.SetSASLState("", nil)
		p.next.ServeLDAP(ctx, w, msg)
	}
}

// bindResponseTracker wraps a [ResponseWriter] during a [BindRequest] to track
// whether the handler wrote a [ResultSASLBindInProgress] response.
type bindResponseTracker struct {
	ResponseWriter
	inProgress bool
}

// WriteResponse implements [ResponseWriter].
func (t *bindResponseTracker) WriteResponse(resp ResponseOp, controls ...Control) error {
	err := t.ResponseWriter.WriteResponse(resp, controls...)
	if err == nil {
		if br, ok := resp.(*BindResponse); ok && br.Code == ResultSASLBindInProgress {
			t.inProgress = true
		}
	}
	return err
}

// handleStartTLS processes an RFC 4511 section 4.14 StartTLS extended request.
func handleStartTLS(ctx context.Context, w ResponseWriter, sess *ServerSession, req *ExtendedRequest, controls []Control) {
	_, active := sess.TLSConnectionState()
	srv := ServerFromContext(ctx)
	if !active && (srv == nil || !tlsConfigHasCert(srv.TLSConfig)) {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultProtocolError,
			DiagnosticMessage: "StartTLS not supported",
		})
		return
	}
	if err := CheckCriticalControls(controls); err != nil {
		if ldapErr, ok := errors.AsType[*Error](err); ok {
			_ = w.WriteResponse(&ExtendedResponse{
				Result: ldapErr.Result,
				Name:   OIDStartTLS,
			})
		}
		return
	}
	if active {
		_ = w.WriteResponse(&ExtendedResponse{
			Code:              ResultOperationsError,
			DiagnosticMessage: "TLS already active",
			Name:              OIDStartTLS,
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
	if err := sess.WaitHandlers(ctx); err != nil {
		return
	}

	sess.UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
		return tls.Server(nc, srv.TLSConfig), nil
	})
	_ = w.WriteResponse(&ExtendedResponse{
		Code: ResultSuccess,
		Name: OIDStartTLS,
	})
}
