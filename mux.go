package ldap

import "context"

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
