package ldap

import (
	"context"
	"errors"
	"fmt"
	"iter"
)

// requestConfig holds options for a single client request.
type requestConfig struct {
	controls     []Control
	respControls *[]Control
}

// RequestOption configures a single client request.
type RequestOption struct {
	apply func(*requestConfig) error
}

// WithControls attaches controls to a client request.
func WithControls(controls ...ControlMarshaler) RequestOption {
	return RequestOption{
		apply: func(c *requestConfig) error {
			for _, m := range controls {
				if m == nil {
					return errors.New("ldap: nil control")
				}
				ctrl, err := m.MarshalControl()
				if err != nil {
					return err
				}
				c.controls = append(c.controls, ctrl)
			}
			return nil
		},
	}
}

// ResponseControls writes the controls attached to the final response into
// *dst. Controls are populated even when the server returns a non-success LDAP
// result ([*Error]).
func ResponseControls(dst *[]Control) RequestOption {
	return RequestOption{
		apply: func(c *requestConfig) error {
			c.respControls = dst
			return nil
		},
	}
}

// buildRequestConfig applies opts and returns the resolved requestConfig.
func buildRequestConfig(opts ...RequestOption) (requestConfig, error) {
	var rc requestConfig
	for _, opt := range opts {
		if opt.apply != nil {
			if err := opt.apply(&rc); err != nil {
				return requestConfig{}, err
			}
		}
	}
	return rc, nil
}

// doSingle reads a single response from seq and asserts it to Resp. Any
// [IntermediateResponse] messages are skipped.
func doSingle[Resp Response](seq iter.Seq2[Message, error]) (Resp, error) {
	var zero Resp
	for msg, err := range seq {
		if err != nil {
			return zero, err
		}
		if _, ok := msg.Op.(*IntermediateResponse); ok {
			continue
		}
		resp, ok := msg.Op.(Resp)
		if !ok {
			return zero, fmt.Errorf("ldap: unexpected response %T", msg.Op)
		}
		return resp, nil
	}
	return zero, errors.New("ldap: missing response")
}

// Client executes typed LDAP operations over a [RoundTripper].
type Client struct {
	// Transport executes individual LDAP requests. It must be non-nil.
	Transport RoundTripper
}

// Do sends req over [Client.Transport] with opts and yields its response
// messages in wire order, following the [RoundTripper] contract.
func (c *Client) Do(ctx context.Context, req Request, opts ...RequestOption) iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if c == nil || c.Transport == nil {
			yield(Message{}, errors.New("ldap: nil transport"))
			return
		}
		if req == nil {
			yield(Message{}, errors.New("ldap: nil request"))
			return
		}
		rc, err := buildRequestConfig(opts...)
		if err != nil {
			yield(Message{}, err)
			return
		}
		for msg, err := range c.Transport.RoundTrip(ctx, req, rc.controls...) {
			if err != nil {
				yield(Message{}, err)
				return
			}
			if rc.respControls != nil && isFinalResponse(msg.Op) {
				*rc.respControls = msg.Controls
			}
			if !yield(msg, nil) {
				return
			}
		}
	}
}

// Search prepares a lazy search operation for req. No request is sent until
// [Search.Collect], [Search.Entries], or [Search.Messages] is called.
func (c *Client) Search(ctx context.Context, req *SearchRequest, opts ...RequestOption) *Search {
	if req == nil {
		return &Search{initErr: errors.New("ldap: nil search request")}
	}
	return &Search{seq: c.Do(ctx, req, opts...)}
}

// Compare sends a [CompareRequest] and reports whether the assertion matched
// ([ResultCompareTrue] returns true, [ResultCompareFalse] returns false). All
// other LDAP result codes return an [*Error].
func (c *Client) Compare(ctx context.Context, req *CompareRequest, opts ...RequestOption) (bool, error) {
	if req == nil {
		return false, errors.New("ldap: nil compare request")
	}
	resp, err := doSingle[*CompareResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return false, err
	}
	switch resp.Code {
	case ResultCompareTrue:
		return true, nil
	case ResultCompareFalse:
		return false, nil
	default:
		return false, &Error{Result: resp.Result}
	}
}

// Add sends an [AddRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Add(ctx context.Context, req *AddRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil add request")
	}
	resp, err := doSingle[*AddResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
}

// Modify sends a [ModifyRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Modify(ctx context.Context, req *ModifyRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil modify request")
	}
	resp, err := doSingle[*ModifyResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
}

// Del sends a [DelRequest]. Non-success LDAP results return an [*Error].
func (c *Client) Del(ctx context.Context, req *DelRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil delete request")
	}
	resp, err := doSingle[*DelResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
}

// ModifyDN sends a [ModifyDNRequest]. Non-success LDAP results return an
// [*Error].
func (c *Client) ModifyDN(ctx context.Context, req *ModifyDNRequest, opts ...RequestOption) error {
	if req == nil {
		return errors.New("ldap: nil modify DN request")
	}
	resp, err := doSingle[*ModifyDNResponse](c.Do(ctx, req, opts...))
	if err != nil {
		return err
	}
	if resp.Code != ResultSuccess {
		return &Error{Result: resp.Result}
	}
	return nil
}

// Extended sends an extended request and decodes the response into *Resp via
// [ExtendedUnmarshaler]. Interpretation of the response is left to Resp's
// UnmarshalExtended implementation.
func (c *Client) Extended[Resp any, PResp interface {
	*Resp
	ExtendedUnmarshaler[ExtendedResponse]
}](ctx context.Context, req ExtendedMarshaler[ExtendedRequest], opts ...RequestOption) (*Resp, error) {
	if req == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	wireReq, err := req.MarshalExtended()
	if err != nil {
		return nil, err
	}
	if wireReq == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	raw, err := doSingle[*ExtendedResponse](c.Do(ctx, wireReq, opts...))
	if err != nil {
		return nil, err
	}
	return raw.Unmarshal[Resp, PResp]()
}

// Search executes and streams an LDAP search operation. Each Search may be
// consumed once via [Search.Collect], [Search.Entries], or [Search.Messages].
type Search struct {
	seq     iter.Seq2[Message, error]
	initErr error

	used     bool
	refs     []URI
	controls []Control
}

// Collect runs the search and collects all [SearchResultEntry] values. If the
// search fails partway through (for example, with [ResultSizeLimitExceeded]),
// Collect returns the entries received so far alongside the error.
func (s *Search) Collect() ([]*SearchResultEntry, error) {
	var entries []*SearchResultEntry
	for entry, err := range s.Entries() {
		if err != nil {
			return entries, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Entries runs the search and yields each [SearchResultEntry]. Search
// references and final response controls are recorded in [Search.References]
// and [Search.Controls]. A non-success [SearchResultDone] yields an [*Error]
// and terminates the search. Breaking out of the loop abandons the search.
func (s *Search) Entries() iter.Seq2[*SearchResultEntry, error] {
	return func(yield func(*SearchResultEntry, error) bool) {
		for msg, err := range s.Messages() {
			if err != nil {
				yield(nil, err)
				return
			}
			switch op := msg.Op.(type) {
			case *SearchResultEntry:
				if !yield(op, nil) {
					return
				}
			case *SearchResultReference, *IntermediateResponse:
			case *SearchResultDone:
				if op.Code != ResultSuccess {
					yield(nil, &Error{Result: op.Result})
				}
				return
			default:
				yield(nil, fmt.Errorf("ldap: unexpected search response %T", msg.Op))
				return
			}
		}
		yield(nil, errors.New("ldap: incomplete search response"))
	}
}

// Messages runs the search and yields every incoming [Message] in wire order.
// Breaking out of the loop abandons the search.
func (s *Search) Messages() iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if s.used {
			yield(Message{}, errors.New("ldap: search already consumed"))
			return
		}
		s.used = true
		if s.initErr != nil {
			yield(Message{}, s.initErr)
			return
		}
		for msg, err := range s.seq {
			if err != nil {
				yield(Message{}, err)
				return
			}
			switch op := msg.Op.(type) {
			case *SearchResultReference:
				s.refs = append(s.refs, op.URIs...)
			case *SearchResultDone:
				s.controls = msg.Controls
			}
			if !yield(msg, nil) {
				return
			}
		}
	}
}

// References returns all referral URIs received in [SearchResultReference]
// messages during the search.
func (s *Search) References() []URI {
	return s.refs
}

// Controls returns the controls attached to the final [SearchResultDone]
// message.
func (s *Search) Controls() []Control {
	return s.controls
}
