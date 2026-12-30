package ldap

import (
	"errors"
	"strconv"

	"codello.dev/asn1"
	"codello.dev/ldap/filter"
)

// Message is an LDAP protocol data unit (LDAPMessage in RFC 4511,
// section 4.1.1).
type Message struct {
	ID       MessageID
	Op       ProtocolOp
	Controls []Control
}

// ProtocolOp is an LDAP protocol operation carried in a [Message]. All concrete
// implementations are pointer types. Unknown extensible operations decode as
// nil.
type ProtocolOp interface {
	isProtocolOp(_ asn1.ChoiceOf[operationAlts])
}

// RequestOp is an LDAP [ProtocolOp] sent by a client to a server.
type RequestOp interface {
	ProtocolOp
	isRequestOp()
}

// ResponseOp is an LDAP [ProtocolOp] sent by a server to a client.
type ResponseOp interface {
	ProtocolOp
	finalResponse() (ResultCode, bool)
}

// BindRequest initiates authentication on an LDAP session (RFC 4511,
// section 4.2).
type BindRequest struct {
	Version        int
	Name           string
	Authentication AuthenticationChoice
}

// AuthenticationChoice is the authentication method in a [BindRequest]
// (RFC 4511, section 4.2). Implementations are [*SimpleAuth] and
// [*SASLCredentials]. Unknown extensible alternatives decode as nil.
type AuthenticationChoice interface {
	isAuthenticationChoice(_ asn1.ChoiceOf[authenticationAlts])
}

// SimpleAuth is simple password authentication for a [BindRequest].
type SimpleAuth struct {
	Password []byte
}

// SASLCredentials holds SASL authentication credentials for a [BindRequest].
type SASLCredentials struct {
	Mechanism   string
	Credentials []byte
}

func (*SimpleAuth) isAuthenticationChoice(asn1.ChoiceOf[authenticationAlts])      {}
func (*SASLCredentials) isAuthenticationChoice(asn1.ChoiceOf[authenticationAlts]) {}

// BindResponse is the server response to a [BindRequest] (RFC 4511,
// section 4.2.2).
type BindResponse struct {
	Result
	ServerSASLCreds []byte
}

// UnbindRequest terminates an LDAP session (RFC 4511, section 4.3).
type UnbindRequest struct{}

// SearchScope specifies the portion of the directory tree searched by a
// [SearchRequest] (RFC 4511, section 4.5.1.2).
type SearchScope int

// SearchScope values defined in RFC 4511, section 4.5.1.2.
const (
	ScopeBaseObject   SearchScope = 0
	ScopeSingleLevel  SearchScope = 1
	ScopeWholeSubtree SearchScope = 2
)

// String returns the RFC 4511 name of s, or "SearchScope(n)" for unknown
// values.
func (s SearchScope) String() string {
	switch s {
	case ScopeBaseObject:
		return "baseObject"
	case ScopeSingleLevel:
		return "singleLevel"
	case ScopeWholeSubtree:
		return "wholeSubtree"
	default:
		return "SearchScope(" + strconv.Itoa(int(s)) + ")"
	}
}

// DerefAliases specifies how aliases are dereferenced during a [SearchRequest]
// (RFC 4511, section 4.5.1.3).
type DerefAliases int

// DerefAliases values defined in RFC 4511, section 4.5.1.3.
const (
	DerefNever          DerefAliases = 0
	DerefInSearching    DerefAliases = 1
	DerefFindingBaseObj DerefAliases = 2
	DerefAlways         DerefAliases = 3
)

// String returns the RFC 4511 name of d, or "DerefAliases(n)" for unknown
// values.
func (d DerefAliases) String() string {
	switch d {
	case DerefNever:
		return "neverDerefAliases"
	case DerefInSearching:
		return "derefInSearching"
	case DerefFindingBaseObj:
		return "derefFindingBaseObj"
	case DerefAlways:
		return "derefAlways"
	default:
		return "DerefAliases(" + strconv.Itoa(int(d)) + ")"
	}
}

// SearchRequest requests entries matching a search filter (RFC 4511,
// section 4.5.1).
type SearchRequest struct {
	BaseObject   string
	Scope        SearchScope
	DerefAliases DerefAliases
	SizeLimit    uint32
	TimeLimit    uint32
	TypesOnly    bool
	Filter       filter.Filter
	Attributes   []string
}

// SearchResultEntry carries a single entry matched by a [SearchRequest]
// (RFC 4511, section 4.5.2).
type SearchResultEntry struct {
	ObjectName string
	Attributes []PartialAttribute
}

// SearchResultDone marks the end of responses to a [SearchRequest] (RFC 4511,
// section 4.5.2).
type SearchResultDone struct {
	Result
}

// SearchResultReference carries referral URIs for a [SearchRequest] (RFC 4511,
// section 4.5.3). URIs must be non-empty when encoded.
type SearchResultReference struct {
	URIs []URI
}

// ModifyOperation specifies the kind of attribute change in a [ModifyChange]
// (RFC 4511, section 4.6).
type ModifyOperation int

// ModifyOperation values defined in RFC 4511, section 4.6.
const (
	ModifyAdd     ModifyOperation = 0
	ModifyDelete  ModifyOperation = 1
	ModifyReplace ModifyOperation = 2
)

// String returns the RFC 4511 name of op, or "ModifyOperation(n)" for unknown
// values.
func (op ModifyOperation) String() string {
	switch op {
	case ModifyAdd:
		return "add"
	case ModifyDelete:
		return "delete"
	case ModifyReplace:
		return "replace"
	default:
		return "ModifyOperation(" + strconv.Itoa(int(op)) + ")"
	}
}

// ModifyChange is a single attribute modification in a [ModifyRequest]
// (RFC 4511, section 4.6).
type ModifyChange struct {
	Operation    ModifyOperation
	Modification PartialAttribute
}

// ModifyRequest modifies an existing entry in the directory (RFC 4511,
// section 4.6).
type ModifyRequest struct {
	Object  string
	Changes []ModifyChange
}

// ModifyResponse is the server response to a [ModifyRequest] (RFC 4511,
// section 4.6).
type ModifyResponse struct {
	Result
}

// AddRequest adds a new entry to the directory (RFC 4511, section 4.7).
type AddRequest struct {
	Entry      string
	Attributes []Attribute
}

// AddResponse is the server response to an [AddRequest] (RFC 4511,
// section 4.7).
type AddResponse struct {
	Result
}

// DelRequest deletes the named leaf entry from the directory (RFC 4511,
// section 4.8).
type DelRequest struct {
	Entry string
}

// DelResponse is the server response to a [DelRequest] (RFC 4511,
// section 4.8).
type DelResponse struct {
	Result
}

// ModifyDNRequest renames or moves an entry in the directory (RFC 4511,
// section 4.9).
type ModifyDNRequest struct {
	Entry        string
	NewRDN       string
	DeleteOldRDN bool
	NewSuperior  *string
}

// ModifyDNResponse is the server response to a [ModifyDNRequest] (RFC 4511,
// section 4.9).
type ModifyDNResponse struct {
	Result
}

// CompareRequest tests whether an entry contains a given attribute value
// (RFC 4511, section 4.10).
type CompareRequest struct {
	Entry string
	AVA   AttributeValueAssertion
}

// CompareResponse is the server response to a [CompareRequest] (RFC 4511,
// section 4.10).
type CompareResponse struct {
	Result
}

// AbandonRequest cancels an in-progress operation identified by its [MessageID]
// (RFC 4511, section 4.11).
type AbandonRequest struct {
	MessageID MessageID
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

// ExtendedRequest invokes an extended operation identified by Name (RFC 4511,
// section 4.12).
//
// Typed extended requests implement [ExtendedMarshaler] and
// [ExtendedUnmarshaler] with ExtendedRequest as the type argument. Use
// [ExtendedRequest.Unmarshal] to decode a request into a typed value.
type ExtendedRequest struct {
	Name  OID
	Value []byte
}

// MarshalExtended implements [ExtendedMarshaler]. It returns r unchanged, or an
// error if r is nil.
func (r *ExtendedRequest) MarshalExtended() (*ExtendedRequest, error) {
	if r == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	return r, nil
}

// UnmarshalExtended implements [ExtendedUnmarshaler]. It copies req into r, or
// returns an error if req is nil.
func (r *ExtendedRequest) UnmarshalExtended(req *ExtendedRequest) error {
	if req == nil {
		return errors.New("ldap: nil extended request")
	}
	*r = *req
	return nil
}

// Unmarshal decodes r into a value of type *T.
func (r *ExtendedRequest) Unmarshal[T any, PT interface {
	*T
	ExtendedUnmarshaler[ExtendedRequest]
}]() (*T, error) {
	if r == nil {
		return nil, errors.New("ldap: nil extended request")
	}
	var v T
	if err := PT(&v).UnmarshalExtended(r); err != nil {
		return nil, err
	}
	return &v, nil
}

// ExtendedResponse is the server response to an [ExtendedRequest] or an
// unsolicited notification (RFC 4511, sections 4.12 and 4.4).
//
// Typed extended responses implement [ExtendedMarshaler] and
// [ExtendedUnmarshaler] with ExtendedResponse as the type argument. Use
// [ExtendedResponse.Unmarshal] to decode a response into a typed value.
type ExtendedResponse struct {
	Result
	Name  OID
	Value []byte
}

// MarshalExtended implements [ExtendedMarshaler]. It returns r unchanged, or an
// error if r is nil.
func (r *ExtendedResponse) MarshalExtended() (*ExtendedResponse, error) {
	if r == nil {
		return nil, errors.New("ldap: nil extended response")
	}
	return r, nil
}

// UnmarshalExtended implements [ExtendedUnmarshaler]. It copies resp into r, or
// returns an error if resp is nil.
func (r *ExtendedResponse) UnmarshalExtended(resp *ExtendedResponse) error {
	if resp == nil {
		return errors.New("ldap: nil extended response")
	}
	*r = *resp
	return nil
}

// Unmarshal decodes r into a value of type *T.
func (r *ExtendedResponse) Unmarshal[T any, PT interface {
	*T
	ExtendedUnmarshaler[ExtendedResponse]
}]() (*T, error) {
	if r == nil {
		return nil, errors.New("ldap: nil extended response")
	}
	var v T
	if err := PT(&v).UnmarshalExtended(r); err != nil {
		return nil, err
	}
	return &v, nil
}

// IntermediateResponse carries intermediate information before a final
// operation response (RFC 4511, section 4.13).
type IntermediateResponse struct {
	Name  OID
	Value []byte
}

func (*BindRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])           {}
func (*BindResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])          {}
func (*UnbindRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])         {}
func (*SearchRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])         {}
func (*SearchResultEntry) isProtocolOp(asn1.ChoiceOf[operationAlts])     {}
func (*SearchResultDone) isProtocolOp(asn1.ChoiceOf[operationAlts])      {}
func (*SearchResultReference) isProtocolOp(asn1.ChoiceOf[operationAlts]) {}
func (*ModifyRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])         {}
func (*ModifyResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])        {}
func (*AddRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])            {}
func (*AddResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])           {}
func (*DelRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])            {}
func (*DelResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])           {}
func (*ModifyDNRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])       {}
func (*ModifyDNResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])      {}
func (*CompareRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])        {}
func (*CompareResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])       {}
func (*AbandonRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])        {}
func (*ExtendedRequest) isProtocolOp(asn1.ChoiceOf[operationAlts])       {}
func (*ExtendedResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])      {}
func (*IntermediateResponse) isProtocolOp(asn1.ChoiceOf[operationAlts])  {}

func (*BindRequest) isRequestOp()     {}
func (*UnbindRequest) isRequestOp()   {}
func (*SearchRequest) isRequestOp()   {}
func (*ModifyRequest) isRequestOp()   {}
func (*AddRequest) isRequestOp()      {}
func (*DelRequest) isRequestOp()      {}
func (*ModifyDNRequest) isRequestOp() {}
func (*CompareRequest) isRequestOp()  {}
func (*AbandonRequest) isRequestOp()  {}
func (*ExtendedRequest) isRequestOp() {}

func (r *BindResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (*SearchResultEntry) finalResponse() (ResultCode, bool) { return 0, false }

func (r *SearchResultDone) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (*SearchResultReference) finalResponse() (ResultCode, bool) { return 0, false }

func (r *ModifyResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (r *AddResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (r *DelResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (r *ModifyDNResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (r *CompareResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (r *ExtendedResponse) finalResponse() (ResultCode, bool) {
	if r == nil {
		return 0, false
	}
	return r.Code, true
}

func (*IntermediateResponse) finalResponse() (ResultCode, bool) { return 0, false }

// isFinalResponse reports whether op is a final [ResponseOp] that terminates
// the operation for its message ID.
func isFinalResponse(op ProtocolOp) bool {
	if r, ok := op.(ResponseOp); ok {
		_, final := r.finalResponse()
		return final
	}
	return false
}
