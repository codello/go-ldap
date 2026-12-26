package ldap

import (
	"context"
	"errors"
	"log/slog"
	"sync"
)


































// defaultHandler is used when [Server.Handler] is nil.
type defaultHandler struct{}

func (defaultHandler) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	switch msg.Op.(type) {
	case *UnbindRequest:
		if sess := SessionFromContext(ctx); sess != nil {
			_ = sess.Close()
		}
	case *ExtendedRequest:
		_ = w.WriteResponse(&ExtendedResponse{Code: ResultProtocolError})
	}
}
