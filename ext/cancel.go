package ext

import (
	"context"
	"errors"
	"fmt"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

// OIDCancel is the OID of the Cancel extended operation (RFC 3909).
const OIDCancel = ldap.OIDCancel

// CancelRequest is the request payload for the Cancel extended operation
// (RFC 3909, section 2.1).
type CancelRequest struct {
	ID ldap.MessageID
}

// cancelRequestValue is the BER wire representation of cancelRequestValue
// (RFC 3909, section 2.1).
type cancelRequestValue struct {
	CancelID ldap.MessageID
}

// MarshalExtended implements [ldap.ExtendedMarshaler].
func (r *CancelRequest) MarshalExtended() (*ldap.ExtendedRequest, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil cancel request")
	}
	val, err := ber.Marshal(cancelRequestValue{CancelID: r.ID}, ldap.EncodingOptions)
	if err != nil {
		return nil, err
	}
	return &ldap.ExtendedRequest{
		Name:  OIDCancel,
		Value: val,
	}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler].
func (r *CancelRequest) UnmarshalExtended(req *ldap.ExtendedRequest) error {
	if req == nil {
		return errors.New("ldap/ext: nil extended request")
	}
	if req.Name != OIDCancel {
		return fmt.Errorf("ldap/ext: unexpected OID %q, want %q", req.Name, OIDCancel)
	}
	if req.Value == nil {
		return errors.New("ldap/ext: cancel request requires a value")
	}
	var v cancelRequestValue
	if err := ber.Unmarshal(req.Value, &v); err != nil {
		return err
	}
	r.ID = v.CancelID
	return nil
}

// CancelResponse is the response payload for the Cancel extended operation
// (RFC 3909, section 2.2).
type CancelResponse struct{}

// MarshalExtended implements [ldap.ExtendedMarshaler].
func (r *CancelResponse) MarshalExtended() (*ldap.ExtendedResponse, error) {
	if r == nil {
		return nil, errors.New("ldap/ext: nil cancel response")
	}
	return &ldap.ExtendedResponse{Code: ldap.ResultSuccess}, nil
}

// UnmarshalExtended implements [ldap.ExtendedUnmarshaler]. If resp.Code is not
// [ldap.ResultSuccess], it returns an [*ldap.Error] carrying resp.Result.
func (*CancelResponse) UnmarshalExtended(resp *ldap.ExtendedResponse) error {
	if resp == nil {
		return errors.New("ldap/ext: nil extended response")
	}
	if resp.Code != ldap.ResultSuccess {
		return &ldap.Error{Result: resp.Result}
	}
	if resp.Name != "" {
		return fmt.Errorf("ldap/ext: cancel response must not have a name, got %q", resp.Name)
	}
	if resp.Value != nil {
		return errors.New("ldap/ext: cancel response must not have a value")
	}
	return nil
}

// Cancel handles Cancel extended requests by calling [ldap.ServerSession.Cancel].
func Cancel(ctx context.Context, req *CancelRequest) (*CancelResponse, error) {
	sess := ldap.SessionFromContext(ctx)
	if sess == nil {
		return nil, errors.New("ldap/ext: no session in context")
	}
	if err := sess.Cancel(ctx, req.ID); err != nil {
		return nil, err
	}
	return &CancelResponse{}, nil
}
