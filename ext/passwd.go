package ext

import (
	"errors"
	"fmt"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

// OIDPasswordModify is the OID of the Password Modify extended operation
// (RFC 3062).
const OIDPasswordModify ldap.OID = "1.3.6.1.4.1.4203.1.11.1"

// PasswordModifyRequest is the request payload for the Password Modify
// extended operation (RFC 3062, section 2.1). Nil fields are omitted on the
// wire.
type PasswordModifyRequest struct {
	UserIdentity []byte
	OldPassword  []byte
	NewPassword  []byte
}

// passwdModifyRequestValue is the BER wire representation of
// PasswdModifyRequestValue (RFC 3062, section 2).
type passwdModifyRequestValue struct {
	UserIdentity []byte `asn1:"tag:0,optional"`
	OldPasswd    []byte `asn1:"tag:1,optional"`
	NewPasswd    []byte `asn1:"tag:2,optional"`
}

// MarshalExtended implements [ldap.ExtendedMarshaler]. When all fields are nil,
// the request value is omitted per RFC 3062, section 2.1.
func (r *PasswordModifyRequest) MarshalExtended() (*ldap.ExtendedRequest, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil password modify request")
	}
	if r.UserIdentity == nil && r.OldPassword == nil && r.NewPassword == nil {
		return &ldap.ExtendedRequest{Name: OIDPasswordModify}, nil
	}
	val, err := ber.Marshal(passwdModifyRequestValue{
		UserIdentity: r.UserIdentity,
		OldPasswd:    r.OldPassword,
		NewPasswd:    r.NewPassword,
	}, ldap.EncodingOptions)
	if err != nil {
		return nil, err
	}
	return &ldap.ExtendedRequest{
		Name:  OIDPasswordModify,
		Value: val,
	}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler].
func (r *PasswordModifyRequest) UnmarshalExtended(req *ldap.ExtendedRequest) error {
	if req == nil {
		return errors.New("ldap/ext: nil extended request")
	}
	if req.Name != OIDPasswordModify {
		return fmt.Errorf("ldap/ext: unexpected OID %q, want %q", req.Name, OIDPasswordModify)
	}
	if req.Value == nil {
		*r = PasswordModifyRequest{}
		return nil
	}
	var v passwdModifyRequestValue
	if err := ber.Unmarshal(req.Value, &v); err != nil {
		return err
	}
	if v.UserIdentity == nil && v.OldPasswd == nil && v.NewPasswd == nil {
		return errors.New("ldap/ext: password modify request value must contain at least one field")
	}
	*r = PasswordModifyRequest{
		UserIdentity: v.UserIdentity,
		OldPassword:  v.OldPasswd,
		NewPassword:  v.NewPasswd,
	}
	return nil
}

// PasswordModifyResponse is the response payload for the Password Modify
// extended operation (RFC 3062, section 2.2). A nil GeneratedPassword omits
// the response value on the wire.
type PasswordModifyResponse struct {
	GeneratedPassword []byte
}

// passwdModifyResponseValue is the BER wire representation of
// PasswdModifyResponseValue (RFC 3062, section 2).
type passwdModifyResponseValue struct {
	GenPasswd []byte `asn1:"tag:0,optional"`
}

// MarshalExtended implements [ldap.ExtendedMarshaler]. When GeneratedPassword
// is nil, the response value is omitted per RFC 3062, section 2.2.
func (r *PasswordModifyResponse) MarshalExtended() (*ldap.ExtendedResponse, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil password modify response")
	}
	if r.GeneratedPassword == nil {
		return &ldap.ExtendedResponse{Code: ldap.ResultSuccess}, nil
	}
	val, err := ber.Marshal(passwdModifyResponseValue{
		GenPasswd: r.GeneratedPassword,
	}, ldap.EncodingOptions)
	if err != nil {
		return nil, err
	}
	return &ldap.ExtendedResponse{
		Code:  ldap.ResultSuccess,
		Value: val,
	}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler]. If resp.Code is not
// [ldap.ResultSuccess], it returns an [*ldap.Error] carrying resp.Result.
func (r *PasswordModifyResponse) UnmarshalExtended(resp *ldap.ExtendedResponse) error {
	if resp == nil {
		return errors.New("ldap/ext: nil extended response")
	}
	if resp.Code != ldap.ResultSuccess {
		return &ldap.Error{Result: resp.Result}
	}
	if resp.Name != "" {
		return fmt.Errorf("ldap/ext: password modify response must not have a name, got %q", resp.Name)
	}
	if resp.Value == nil {
		*r = PasswordModifyResponse{}
		return nil
	}
	var v passwdModifyResponseValue
	if err := ber.Unmarshal(resp.Value, &v); err != nil {
		return err
	}
	if v.GenPasswd == nil {
		return errors.New("ldap/ext: password modify response value must contain genPasswd")
	}
	*r = PasswordModifyResponse{
		GeneratedPassword: v.GenPasswd,
	}
	return nil
}
