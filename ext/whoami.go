package ext

import (
	"context"
	"errors"
	"fmt"

	"codello.dev/ldap"
)

// OIDWhoAmI is the OID of the Who Am I extended operation (RFC 4532).
const OIDWhoAmI ldap.OID = "1.3.6.1.4.1.4203.1.11.3"

// WhoAmIRequest is the request payload for the Who Am I extended operation
// (RFC 4532, section 2.1).
type WhoAmIRequest struct{}

// MarshalExtended implements [ldap.ExtendedMarshaler].
func (r *WhoAmIRequest) MarshalExtended() (*ldap.ExtendedRequest, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil Who Am I request")
	}
	return &ldap.ExtendedRequest{Name: OIDWhoAmI}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler].
func (*WhoAmIRequest) UnmarshalExtended(req *ldap.ExtendedRequest) error {
	if req == nil {
		return errors.New("ldap/ext: nil extended request")
	}
	if req.Name != OIDWhoAmI {
		return fmt.Errorf("ldap/ext: unexpected OID %q, want %q", req.Name, OIDWhoAmI)
	}
	if req.Value != nil {
		return errors.New("ldap/ext: Who Am I request must not have a value")
	}
	return nil
}

// WhoAmIResponse is the response payload for the Who Am I extended operation
// (RFC 4532, section 2.2).
type WhoAmIResponse struct {
	AuthzID ldap.AuthzID
}

// MarshalExtended implements [ldap.ExtendedMarshaler].
func (r *WhoAmIResponse) MarshalExtended() (*ldap.ExtendedResponse, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil Who Am I response")
	}
	val := []byte{}
	if !r.AuthzID.IsAnonymous() {
		val = []byte(r.AuthzID.String())
	}
	return &ldap.ExtendedResponse{
		Code:  ldap.ResultSuccess,
		Value: val,
	}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler]. If resp.Code is not
// [ldap.ResultSuccess], it returns an [*ldap.Error] carrying resp.Result.
func (r *WhoAmIResponse) UnmarshalExtended(resp *ldap.ExtendedResponse) error {
	if resp == nil {
		return errors.New("ldap/ext: nil extended response")
	}
	if resp.Code != ldap.ResultSuccess {
		return &ldap.Error{Result: resp.Result}
	}
	if resp.Name != "" {
		return fmt.Errorf("ldap/ext: Who Am I response must not have a name, got %q", resp.Name)
	}
	if resp.Value == nil {
		r.AuthzID = ldap.AuthzID{}
		return nil
	}
	id, err := ldap.ParseAuthzID(string(resp.Value))
	if err != nil {
		return err
	}
	r.AuthzID = id
	return nil
}

// WhoAmI handles Who Am I extended requests by returning the session's current
// authorization identity, or anonymous if ctx has no session.
func WhoAmI(ctx context.Context, _ *WhoAmIRequest) (*WhoAmIResponse, error) {
	var id ldap.AuthzID
	if sess := ldap.SessionFromContext(ctx); sess != nil {
		id = sess.AuthzID()
	}
	return &WhoAmIResponse{AuthzID: id}, nil
}
