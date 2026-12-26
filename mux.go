package ldap

import (
	"context"
	"errors"
	"log/slog"
	"sync"
)

type muxContextKey struct{}

// muxContext is the [context.Context] implementation used by [ServeMux] to
// carry per-request controls and response writer state.
type muxContext struct {
	context.Context //nolint:containedctx // muxContext implements context.Context
	reqControls     []Control
	w               ResponseWriter

	mu           sync.Mutex
	respControls []Control
}

// Value implements [context.Context].
func (c *muxContext) Value(key any) any {
	if key == (muxContextKey{}) {
		return c
	}
	return c.Context.Value(key)
}

// responseControls returns the response controls queued for the final response.
func (c *muxContext) responseControls() []Control {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.respControls
}

// logger returns the server error logger from c, falling back to [slog.Default].
func (c *muxContext) logger() *slog.Logger {
	if srv := ServerFromContext(c); srv != nil {
		return srv.logger()
	}
	return slog.Default()
}

// handleWriteError logs an [*EncodeError] and sends a fallback [ResultOther]
// response without controls.
func (c *muxContext) handleWriteError(msg Message, err error) {
	if _, ok := errors.AsType[*EncodeError](err); ok {
		c.logger().ErrorContext(c, "ldap: failed to encode response",
			"messageID", msg.ID,
			"err", err,
		)
		_ = WriteResult(c.w, msg.Op, Result{
			Code:              ResultOther,
			DiagnosticMessage: "internal error",
		})
	}
}

// writeResponse writes resp with any queued response controls and handles
// encoding errors.
func (c *muxContext) writeResponse(msg Message, resp Response) {
	c.handleWriteError(msg, c.w.WriteResponse(resp, c.responseControls()...))
}

// writeResult converts err into an LDAP [Result] and writes the matching
// response for msg.Op. Queued response controls are included on success and
// [*Error] results, and omitted on internal errors.
func (c *muxContext) writeResult(msg Message, err error) {
	res := Result{Code: ResultSuccess}
	if ldapErr, ok := errors.AsType[*Error](err); ok {
		res = ldapErr.Result
	} else if err != nil {
		cause := context.Cause(c)
		if errors.Is(err, ErrRequestAbandoned) || errors.Is(err, ErrSessionClosed) ||
			errors.Is(cause, ErrRequestAbandoned) || errors.Is(cause, ErrSessionClosed) {
			return
		}
		c.logger().ErrorContext(c, "ldap: handler error",
			"messageID", msg.ID,
			"err", err,
		)
		_ = WriteResult(c.w, msg.Op, Result{
			Code:              ResultOther,
			DiagnosticMessage: "internal error",
		})
		return
	}
	c.handleWriteError(msg, WriteResult(c.w, msg.Op, res, c.responseControls()...))
}

// RequestControls returns the controls attached to the incoming request in a
// [ServeMux] handler, or nil if none are present. Callers must not modify the
// returned slice.
func RequestControls(ctx context.Context) []Control {
	if c, ok := ctx.Value(muxContextKey{}).(*muxContext); ok {
		return c.reqControls
	}
	return nil
}

// AddResponseControl appends controls to the final response of the current
// [ServeMux] request. AddResponseControl does nothing if ctx does not belong to
// a [ServeMux] request.
func AddResponseControl(ctx context.Context, controls ...Control) {
	if len(controls) == 0 {
		return
	}
	c, ok := ctx.Value(muxContextKey{}).(*muxContext)
	if !ok {
		return
	}
	c.mu.Lock()
	c.respControls = append(c.respControls, controls...)
	c.mu.Unlock()
}

// WriteIntermediate writes an [IntermediateResponse] with optional controls
// for the current [ServeMux] request.
//
// It returns an error if resp is nil, if ctx does not belong to a [ServeMux]
// request that expects a response, or if writing fails.
func WriteIntermediate(ctx context.Context, resp *IntermediateResponse, controls ...Control) error {
	if resp == nil {
		return errors.New("ldap: nil intermediate response")
	}
	c, ok := ctx.Value(muxContextKey{}).(*muxContext)
	if !ok || c.w == nil {
		return errors.New("ldap: intermediate response not allowed")
	}
	return c.w.WriteResponse(resp, controls...)
}

// SearchWriter streams [SearchResultEntry] and [SearchResultReference]
// messages for a [SearchRequest]. It must not be used after the search handler
// returns.
type SearchWriter interface {
	// WriteEntry writes entry with optional controls to the client.
	WriteEntry(entry *SearchResultEntry, controls ...Control) error

	// WriteReference writes ref with optional controls to the client.
	WriteReference(ref *SearchResultReference, controls ...Control) error
}

// muxSearchWriter adapts [muxContext] to [SearchWriter] without exposing
// [SearchWriter] on the request context.
type muxSearchWriter muxContext

// WriteEntry implements [SearchWriter].
func (w *muxSearchWriter) WriteEntry(entry *SearchResultEntry, controls ...Control) error {
	if entry == nil {
		return errors.New("ldap: nil search result entry")
	}
	return w.w.WriteResponse(entry, controls...)
}

// WriteReference implements [SearchWriter].
func (w *muxSearchWriter) WriteReference(ref *SearchResultReference, controls ...Control) error {
	if ref == nil {
		return errors.New("ldap: nil search result reference")
	}
	return w.w.WriteResponse(ref, controls...)
}

// ServeMux routes LDAP requests to registered handler functions. The zero value
// is ready to use.
//
// Requests without a registered handler receive [ResultUnwillingToPerform],
// extended requests with an unregistered OID receive [ResultProtocolError],
// and unregistered [UnbindRequest] and [AbandonRequest] operations are ignored.
//
// For handlers that return an error, a non-nil [*Error] is sent using its
// [Result]. [ErrRequestAbandoned] and [ErrSessionClosed] are ignored. Other
// errors are logged to [Server.ErrorLog] (or [slog.Default]) and sent as
// [ResultOther] with a generic diagnostic message. If encoding a final response
// fails with an [*EncodeError], the error is logged and [ResultOther] is sent
// instead.
//
// ServeMux is safe for concurrent use.
type ServeMux struct {
	mu       sync.RWMutex
	bind     func(context.Context, *BindRequest) (*BindResponse, error)
	search   func(context.Context, SearchWriter, *SearchRequest) error
	modify   func(context.Context, *ModifyRequest) error
	add      func(context.Context, *AddRequest) error
	del      func(context.Context, *DelRequest) error
	modifyDN func(context.Context, *ModifyDNRequest) error
	compare  func(context.Context, *CompareRequest) (bool, error)
	extended map[OID]func(context.Context, *ExtendedRequest) (*ExtendedResponse, error)
	unbind   func(context.Context, *UnbindRequest)
	abandon  func(context.Context, *AbandonRequest)
}

// HandleBind registers fn to handle [BindRequest] messages. Returning (nil,
// nil) responds with [ResultSuccess]. On successful authentication, fn must
// call [Session.SetAuthzID] to update the session identity. HandleBind panics
// if fn is nil.
func (m *ServeMux) HandleBind(fn func(ctx context.Context, req *BindRequest) (*BindResponse, error)) {
	if fn == nil {
		panic("ldap: nil bind handler")
	}
	m.mu.Lock()
	m.bind = fn
	m.mu.Unlock()
}

// HandleSearch registers fn to handle [SearchRequest] messages. Returning nil
// responds with [SearchResultDone] carrying [ResultSuccess]. HandleSearch
// panics if fn is nil.
func (m *ServeMux) HandleSearch(fn func(ctx context.Context, w SearchWriter, req *SearchRequest) error) {
	if fn == nil {
		panic("ldap: nil search handler")
	}
	m.mu.Lock()
	m.search = fn
	m.mu.Unlock()
}

// HandleModify registers fn to handle [ModifyRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleModify panics if fn is nil.
func (m *ServeMux) HandleModify(fn func(ctx context.Context, req *ModifyRequest) error) {
	if fn == nil {
		panic("ldap: nil modify handler")
	}
	m.mu.Lock()
	m.modify = fn
	m.mu.Unlock()
}

// HandleAdd registers fn to handle [AddRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleAdd panics if fn is nil.
func (m *ServeMux) HandleAdd(fn func(ctx context.Context, req *AddRequest) error) {
	if fn == nil {
		panic("ldap: nil add handler")
	}
	m.mu.Lock()
	m.add = fn
	m.mu.Unlock()
}

// HandleDel registers fn to handle [DelRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleDel panics if fn is nil.
func (m *ServeMux) HandleDel(fn func(ctx context.Context, req *DelRequest) error) {
	if fn == nil {
		panic("ldap: nil delete handler")
	}
	m.mu.Lock()
	m.del = fn
	m.mu.Unlock()
}

// HandleModifyDN registers fn to handle [ModifyDNRequest] messages. Returning
// nil responds with [ResultSuccess]. HandleModifyDN panics if fn is nil.
func (m *ServeMux) HandleModifyDN(fn func(ctx context.Context, req *ModifyDNRequest) error) {
	if fn == nil {
		panic("ldap: nil modify DN handler")
	}
	m.mu.Lock()
	m.modifyDN = fn
	m.mu.Unlock()
}

// HandleCompare registers fn to handle [CompareRequest] messages. The response
// is [ResultCompareTrue] or [ResultCompareFalse] depending on the boolean
// returned by fn. HandleCompare panics if fn is nil.
func (m *ServeMux) HandleCompare(fn func(ctx context.Context, req *CompareRequest) (bool, error)) {
	if fn == nil {
		panic("ldap: nil compare handler")
	}
	m.mu.Lock()
	m.compare = fn
	m.mu.Unlock()
}

// HandleExtended registers fn to handle [ExtendedRequest] messages with request
// name oid. Returning (nil, nil) responds with [ResultSuccess]. HandleExtended
// panics if oid is not a valid [OID] or if fn is nil.
func (m *ServeMux) HandleExtended(oid OID, fn func(ctx context.Context, req *ExtendedRequest) (*ExtendedResponse, error)) {
	if !oid.IsValid() {
		panic("ldap: invalid extended operation OID: " + string(oid))
	}
	if fn == nil {
		panic("ldap: nil extended handler")
	}
	m.mu.Lock()
	if m.extended == nil {
		m.extended = make(map[OID]func(context.Context, *ExtendedRequest) (*ExtendedResponse, error))
	}
	m.extended[oid] = fn
	m.mu.Unlock()
}

// HandleUnbind registers fn to handle [UnbindRequest] messages. Unbind
// requests run synchronously on the session's read loop (see
// [Server.Synchronous]). HandleUnbind panics if fn is nil.
func (m *ServeMux) HandleUnbind(fn func(ctx context.Context, req *UnbindRequest)) {
	if fn == nil {
		panic("ldap: nil unbind handler")
	}
	m.mu.Lock()
	m.unbind = fn
	m.mu.Unlock()
}

// HandleAbandon registers fn to handle [AbandonRequest] messages. Abandon
// requests run synchronously on the session's read loop, so fn should not
// block (see [Server.Synchronous]). HandleAbandon panics if fn is nil.
func (m *ServeMux) HandleAbandon(fn func(ctx context.Context, req *AbandonRequest)) {
	if fn == nil {
		panic("ldap: nil abandon handler")
	}
	m.mu.Lock()
	m.abandon = fn
	m.mu.Unlock()
}

// ServeLDAP implements [Handler].
//
//nolint:contextcheck // reqCtx wraps ctx directly by embedding context.Context
func (m *ServeMux) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	reqCtx := &muxContext{
		Context:     ctx,
		reqControls: msg.Controls,
		w:           w,
	}

	switch op := msg.Op.(type) {
	case *BindRequest:
		m.mu.RLock()
		fn := m.bind
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&BindResponse{Code: ResultUnwillingToPerform})
			return
		}
		resp, err := fn(reqCtx, op)
		if err != nil || resp == nil {
			reqCtx.writeResult(msg, err)
			return
		}
		reqCtx.writeResponse(msg, resp)

	case *SearchRequest:
		m.mu.RLock()
		fn := m.search
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&SearchResultDone{Code: ResultUnwillingToPerform})
			return
		}
		err := fn(reqCtx, (*muxSearchWriter)(reqCtx), op)
		reqCtx.writeResult(msg, err)

	case *ModifyRequest:
		m.mu.RLock()
		fn := m.modify
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&ModifyResponse{Code: ResultUnwillingToPerform})
			return
		}
		reqCtx.writeResult(msg, fn(reqCtx, op))

	case *AddRequest:
		m.mu.RLock()
		fn := m.add
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&AddResponse{Code: ResultUnwillingToPerform})
			return
		}
		reqCtx.writeResult(msg, fn(reqCtx, op))

	case *DelRequest:
		m.mu.RLock()
		fn := m.del
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&DelResponse{Code: ResultUnwillingToPerform})
			return
		}
		reqCtx.writeResult(msg, fn(reqCtx, op))

	case *ModifyDNRequest:
		m.mu.RLock()
		fn := m.modifyDN
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&ModifyDNResponse{Code: ResultUnwillingToPerform})
			return
		}
		reqCtx.writeResult(msg, fn(reqCtx, op))

	case *CompareRequest:
		m.mu.RLock()
		fn := m.compare
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&CompareResponse{Code: ResultUnwillingToPerform})
			return
		}
		matched, err := fn(reqCtx, op)
		if err != nil {
			reqCtx.writeResult(msg, err)
			return
		}
		code := ResultCompareFalse
		if matched {
			code = ResultCompareTrue
		}
		reqCtx.writeResponse(msg, &CompareResponse{Code: code})

	case *ExtendedRequest:
		m.mu.RLock()
		fn := m.extended[op.Name]
		m.mu.RUnlock()
		if fn == nil {
			_ = w.WriteResponse(&ExtendedResponse{Code: ResultProtocolError})
			return
		}
		resp, err := fn(reqCtx, op)
		if err != nil || resp == nil {
			reqCtx.writeResult(msg, err)
			return
		}
		reqCtx.writeResponse(msg, resp)

	case *UnbindRequest:
		m.mu.RLock()
		fn := m.unbind
		m.mu.RUnlock()
		if fn == nil {
			return
		}
		reqCtx.w = nil
		fn(reqCtx, op)

	case *AbandonRequest:
		m.mu.RLock()
		fn := m.abandon
		m.mu.RUnlock()
		if fn == nil {
			return
		}
		reqCtx.w = nil
		fn(reqCtx, op)
	}
}

// emptyMux is the read-only empty [ServeMux] used when a handler is nil.
var emptyMux ServeMux
