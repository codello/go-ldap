package ldap

import "codello.dev/asn1"

// Message is an LDAP protocol data unit (LDAPMessage in RFC 4511,
// section 4.1.1).
type Message struct {
	ID       MessageID
	Op       Operation
	Controls []Control
}

// Operation is an LDAP protocol operation carried in a [Message].
// Unknown extensible operations decode as nil.
type Operation interface {
	isOperation(_ asn1.ChoiceOf[operationAlts])
}

// BindRequest initiates authentication on an LDAP session (RFC 4511,
// section 4.2).
type BindRequest struct {
	Version        int
	Name           DN
	Authentication AuthenticationChoice
}

// AuthenticationChoice is the authentication method in a [BindRequest]
// (RFC 4511, section 4.2). Unknown extensible alternatives decode as nil.
type AuthenticationChoice interface {
	isAuthenticationChoice(_ asn1.ChoiceOf[authenticationAlts])
}

// SimpleAuth is simple password authentication for a [BindRequest].
type SimpleAuth []byte

// SASLCredentials holds SASL authentication credentials for a [BindRequest].
type SASLCredentials struct {
	Mechanism   string
	Credentials []byte
}

func (SimpleAuth) isAuthenticationChoice(asn1.ChoiceOf[authenticationAlts])       {}
func (*SASLCredentials) isAuthenticationChoice(asn1.ChoiceOf[authenticationAlts]) {}

// BindResponse is the server response to a [BindRequest] (RFC 4511,
// section 4.2.2).
type BindResponse struct {
	Result
	ServerSASLCreds []byte
}

// UnbindRequest terminates an LDAP session (RFC 4511, section 4.3).
type UnbindRequest struct{}

// AbandonRequest cancels an in-progress operation identified by its [MessageID]
// (RFC 4511, section 4.11).
type AbandonRequest MessageID

// ExtendedRequest invokes an extended operation identified by Name (RFC 4511,
// section 4.12).
type ExtendedRequest struct {
	Name  OID
	Value []byte
}

// ExtendedResponse is the server response to an [ExtendedRequest] or an
// unsolicited notification (RFC 4511, sections 4.12 and 4.4).
type ExtendedResponse struct {
	Result
	Name  OID
	Value []byte
}

// IntermediateResponse carries intermediate information before a final
// operation response (RFC 4511, section 4.13).
type IntermediateResponse struct {
	Name  OID
	Value []byte
}

func (*BindRequest) isOperation(asn1.ChoiceOf[operationAlts])          {}
func (*BindResponse) isOperation(asn1.ChoiceOf[operationAlts])         {}
func (*UnbindRequest) isOperation(asn1.ChoiceOf[operationAlts])        {}
func (AbandonRequest) isOperation(asn1.ChoiceOf[operationAlts])        {}
func (*ExtendedRequest) isOperation(asn1.ChoiceOf[operationAlts])      {}
func (*ExtendedResponse) isOperation(asn1.ChoiceOf[operationAlts])     {}
func (*IntermediateResponse) isOperation(asn1.ChoiceOf[operationAlts]) {}
