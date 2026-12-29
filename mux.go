package ldap

import (
	"context"
	"errors"
	"log/slog"
	"slices"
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

// handleConfig collects registration options for a [ServeMux] handler.
type handleConfig struct {
	controls []OID
}

// HandleOption configures a handler registration on [ServeMux].
type HandleOption struct {
	apply func(*handleConfig)
}

// SupportedControls declares request control OIDs supported by a [ServeMux]
// handler. SupportedControls panics if any OID is not valid.
func SupportedControls(oids ...OID) HandleOption {
	for _, oid := range oids {
		if !oid.IsValid() {
			panic("ldap: invalid control OID: " + string(oid))
		}
	}
	copied := slices.Clone(oids)
	return HandleOption{
		apply: func(cfg *handleConfig) {
			for _, oid := range copied {
				if !slices.Contains(cfg.controls, oid) {
					cfg.controls = append(cfg.controls, oid)
				}
			}
		},
	}
}

// muxHandler pairs an adapted handler function with its registration
// configuration.
type muxHandler struct {
	fn func(*muxContext, Message)
	handleConfig
}

// newMuxHandler constructs a [muxHandler] by applying opts to fn.
func newMuxHandler(fn func(*muxContext, Message), opts ...HandleOption) muxHandler {
	h := muxHandler{fn: fn}
	for _, opt := range opts {
		if opt.apply != nil {
			opt.apply(&h.handleConfig)
		}
	}
	return h
}

// ExtendedMarshaler is implemented by typed extended operation messages that
// encode to an [*ExtendedRequest] or [*ExtendedResponse].
type ExtendedMarshaler[T any] interface {
	MarshalExtended() (*T, error)
}

// ExtendedUnmarshaler is implemented by pointers to typed extended operation
// messages that decode from an [*ExtendedRequest] or [*ExtendedResponse].
//
// Implementations for [*ExtendedResponse] should check the result code and
// return an [*Error] when the response reports an LDAP error.
type ExtendedUnmarshaler[T any] interface {
	UnmarshalExtended(v *T) error
}

// ServeMux routes LDAP requests to registered handler functions. The zero value
// is ready to use.
//
// Requests without a registered handler receive [ResultUnwillingToPerform],
// extended requests with an unregistered OID receive [ResultProtocolError],
// and unregistered [UnbindRequest] and [AbandonRequest] operations are ignored.
//
// Critical request controls whose OID is not declared via [SupportedControls]
// for the matched handler are rejected with
// [ResultUnavailableCriticalExtension] before the handler is called. Control
// criticality on [UnbindRequest] is ignored per RFC 4511, section 4.1.11.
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
	bind     muxHandler
	search   muxHandler
	modify   muxHandler
	add      muxHandler
	del      muxHandler
	modifyDN muxHandler
	compare  muxHandler
	extended map[OID]muxHandler
	unbind   muxHandler
	abandon  muxHandler
}

// HandleBind registers fn to handle [BindRequest] messages. Returning (nil,
// nil) responds with [ResultSuccess]. On successful authentication, fn must
// call [Session.SetAuthzID] to update the session identity. HandleBind panics
// if fn is nil.
func (m *ServeMux) HandleBind(fn func(ctx context.Context, req *BindRequest) (*BindResponse, error), opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil bind handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		resp, err := fn(reqCtx, msg.Op.(*BindRequest))
		if err != nil || resp == nil {
			reqCtx.writeResult(msg, err)
			return
		}
		reqCtx.writeResponse(msg, resp)
	}, opts...)
	m.mu.Lock()
	m.bind = h
	m.mu.Unlock()
}

// HandleSearch registers fn to handle [SearchRequest] messages. Returning nil
// responds with [SearchResultDone] carrying [ResultSuccess]. HandleSearch
// panics if fn is nil.
func (m *ServeMux) HandleSearch(fn func(ctx context.Context, w SearchWriter, req *SearchRequest) error, opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil search handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		reqCtx.writeResult(msg, fn(reqCtx, (*muxSearchWriter)(reqCtx), msg.Op.(*SearchRequest)))
	}, opts...)
	m.mu.Lock()
	m.search = h
	m.mu.Unlock()
}

// HandleModify registers fn to handle [ModifyRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleModify panics if fn is nil.
func (m *ServeMux) HandleModify(fn func(ctx context.Context, req *ModifyRequest) error, opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil modify handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		reqCtx.writeResult(msg, fn(reqCtx, msg.Op.(*ModifyRequest)))
	}, opts...)
	m.mu.Lock()
	m.modify = h
	m.mu.Unlock()
}

// HandleAdd registers fn to handle [AddRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleAdd panics if fn is nil.
func (m *ServeMux) HandleAdd(fn func(ctx context.Context, req *AddRequest) error, opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil add handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		reqCtx.writeResult(msg, fn(reqCtx, msg.Op.(*AddRequest)))
	}, opts...)
	m.mu.Lock()
	m.add = h
	m.mu.Unlock()
}

// HandleDel registers fn to handle [DelRequest] messages. Returning nil
// responds with [ResultSuccess]. HandleDel panics if fn is nil.
func (m *ServeMux) HandleDel(fn func(ctx context.Context, req *DelRequest) error, opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil delete handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		reqCtx.writeResult(msg, fn(reqCtx, msg.Op.(*DelRequest)))
	}, opts...)
	m.mu.Lock()
	m.del = h
	m.mu.Unlock()
}

// HandleModifyDN registers fn to handle [ModifyDNRequest] messages. Returning
// nil responds with [ResultSuccess]. HandleModifyDN panics if fn is nil.
func (m *ServeMux) HandleModifyDN(fn func(ctx context.Context, req *ModifyDNRequest) error, opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil modify DN handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		reqCtx.writeResult(msg, fn(reqCtx, msg.Op.(*ModifyDNRequest)))
	}, opts...)
	m.mu.Lock()
	m.modifyDN = h
	m.mu.Unlock()
}

// HandleCompare registers fn to handle [CompareRequest] messages. The response
// is [ResultCompareTrue] or [ResultCompareFalse] depending on the boolean
// returned by fn. HandleCompare panics if fn is nil.
func (m *ServeMux) HandleCompare(fn func(ctx context.Context, req *CompareRequest) (bool, error), opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil compare handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		matched, err := fn(reqCtx, msg.Op.(*CompareRequest))
		if err != nil {
			reqCtx.writeResult(msg, err)
			return
		}
		code := ResultCompareFalse
		if matched {
			code = ResultCompareTrue
		}
		reqCtx.writeResponse(msg, &CompareResponse{Code: code})
	}, opts...)
	m.mu.Lock()
	m.compare = h
	m.mu.Unlock()
}

// HandleExtended registers fn to handle [ExtendedRequest] messages with request
// name oid. Decoding errors respond with [ResultProtocolError]. Returning (nil,
// nil) responds with [ResultSuccess]. Response marshal errors are handled like
// errors returned by fn. HandleExtended panics if oid is not a valid [OID] or
// if fn is nil.
func (m *ServeMux) HandleExtended[
	Req, Resp any,
	PReq interface {
		*Req
		ExtendedUnmarshaler[ExtendedRequest]
	},
	PResp interface {
		*Resp
		ExtendedMarshaler[ExtendedResponse]
	},
](
	oid OID,
	fn func(ctx context.Context, req PReq) (PResp, error),
	opts ...HandleOption,
) {
	if !oid.IsValid() {
		panic("ldap: invalid extended operation OID: " + string(oid))
	}
	if fn == nil {
		panic("ldap: nil extended handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		var req Req
		if err := PReq(&req).UnmarshalExtended(msg.Op.(*ExtendedRequest)); err != nil {
			reqCtx.writeResult(msg, &Error{
				Code:              ResultProtocolError,
				DiagnosticMessage: "malformed extended request",
			})
			return
		}
		resp, err := fn(reqCtx, PReq(&req))
		if err != nil || resp == nil {
			reqCtx.writeResult(msg, err)
			return
		}
		rawResp, err := resp.MarshalExtended()
		if err != nil {
			reqCtx.writeResult(msg, err)
			return
		}
		if rawResp == nil {
			reqCtx.writeResult(msg, nil)
			return
		}
		reqCtx.writeResponse(msg, rawResp)
	}, opts...)
	m.mu.Lock()
	if m.extended == nil {
		m.extended = make(map[OID]muxHandler)
	}
	m.extended[oid] = h
	m.mu.Unlock()
}

// HandleUnbind registers fn to handle [UnbindRequest] messages. Unbind
// requests run synchronously on the session's read loop (see
// [Server.Synchronous]). HandleUnbind panics if fn is nil.
func (m *ServeMux) HandleUnbind(fn func(ctx context.Context, req *UnbindRequest)) {
	if fn == nil {
		panic("ldap: nil unbind handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		fn(reqCtx, msg.Op.(*UnbindRequest))
	})
	m.mu.Lock()
	m.unbind = h
	m.mu.Unlock()
}

// HandleAbandon registers fn to handle [AbandonRequest] messages. Abandon
// requests run synchronously on the session's read loop, so fn should not
// block (see [Server.Synchronous]). HandleAbandon panics if fn is nil.
//
// Note that [ProtocolDefaults] doesn't forward Abandon requests.
func (m *ServeMux) HandleAbandon(fn func(ctx context.Context, req *AbandonRequest), opts ...HandleOption) {
	if fn == nil {
		panic("ldap: nil abandon handler")
	}
	h := newMuxHandler(func(reqCtx *muxContext, msg Message) {
		fn(reqCtx, msg.Op.(*AbandonRequest))
	}, opts...)
	m.mu.Lock()
	m.abandon = h
	m.mu.Unlock()
}

// ServeLDAP implements [Handler].
func (m *ServeMux) ServeLDAP(ctx context.Context, w ResponseWriter, msg Message) {
	m.mu.RLock()
	var h muxHandler
	var unregisteredCode ResultCode
	var noResponse, ignoreCritical bool
	switch op := msg.Op.(type) {
	case *BindRequest:
		h, unregisteredCode = m.bind, ResultUnwillingToPerform
	case *SearchRequest:
		h, unregisteredCode = m.search, ResultUnwillingToPerform
	case *ModifyRequest:
		h, unregisteredCode = m.modify, ResultUnwillingToPerform
	case *AddRequest:
		h, unregisteredCode = m.add, ResultUnwillingToPerform
	case *DelRequest:
		h, unregisteredCode = m.del, ResultUnwillingToPerform
	case *ModifyDNRequest:
		h, unregisteredCode = m.modifyDN, ResultUnwillingToPerform
	case *CompareRequest:
		h, unregisteredCode = m.compare, ResultUnwillingToPerform
	case *ExtendedRequest:
		h, unregisteredCode = m.extended[op.Name], ResultProtocolError
	case *UnbindRequest:
		h, noResponse, ignoreCritical = m.unbind, true, true
	case *AbandonRequest:
		h, noResponse = m.abandon, true
	default:
		m.mu.RUnlock()
		return
	}
	m.mu.RUnlock()

	if h.fn == nil {
		if !noResponse {
			_ = WriteResult(w, msg.Op, Result{Code: unregisteredCode})
		}
		return
	}
	var ctrlErr error
	if !ignoreCritical {
		ctrlErr = CheckCriticalControls(msg.Controls, h.controls...)
	}
	if ctrlErr != nil {
		if ldapErr, ok := errors.AsType[*Error](ctrlErr); !noResponse && ok {
			_ = WriteResult(w, msg.Op, ldapErr.Result)
		}
		return
	}
	reqCtx := &muxContext{
		Context:     ctx,
		reqControls: msg.Controls,
	}
	if !noResponse {
		reqCtx.w = w
	}
	h.fn(reqCtx, msg)
}

// emptyMux is the read-only empty [ServeMux] used when a handler is nil.
var emptyMux ServeMux
