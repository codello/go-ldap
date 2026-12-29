package ext_test

import (
	"errors"
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/ext"
)

func TestPasswordModifyRequest(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		val  ext.PasswordModifyRequest
		wire []byte
	}{
		"NoFields": {},
		"AllFields": {
			val: ext.PasswordModifyRequest{
				UserIdentity: []byte("uid=alice"),
				OldPassword:  []byte("old"),
				NewPassword:  []byte("new"),
			},
			wire: []byte{
				0x30, 0x15,
				0x80, 0x09, 'u', 'i', 'd', '=', 'a', 'l', 'i', 'c', 'e',
				0x81, 0x03, 'o', 'l', 'd',
				0x82, 0x03, 'n', 'e', 'w',
			},
		},
		"EmptyNewPassword": {
			val:  ext.PasswordModifyRequest{NewPassword: []byte{}},
			wire: []byte{0x30, 0x02, 0x82, 0x00},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wire := &ldap.ExtendedRequest{Name: ext.OIDPasswordModify, Value: tc.wire}
			if got, err := tc.val.MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
				t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
			}
			if got, err := wire.Unmarshal[ext.PasswordModifyRequest](); err != nil || !reflect.DeepEqual(got, &tc.val) {
				t.Errorf("Unmarshal() = (%#v, %v), want %#v", got, err, tc.val)
			}
		})
	}

	// The BER restrictions of RFC 4511, section 5.1 do not apply to extended
	// operation values.
	t.Run("IndefiniteLength", func(t *testing.T) {
		t.Parallel()
		req := &ldap.ExtendedRequest{
			Name:  ext.OIDPasswordModify,
			Value: []byte{0x30, 0x80, 0x82, 0x01, 'x', 0x00, 0x00},
		}
		if got, err := req.Unmarshal[ext.PasswordModifyRequest](); err != nil || string(got.NewPassword) != "x" {
			t.Errorf("Unmarshal() = (%#v, %v), want new password x", got, err)
		}
	})

	invalid := map[string]*ldap.ExtendedRequest{
		"WrongOID":      {Name: "1.2.3.4"},
		"EmptyValue":    {Name: ext.OIDPasswordModify, Value: []byte{}},
		"EmptySequence": {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x00}},
		"UnknownTag":    {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x03, 0x83, 0x01, 'x'}},
		"TrailingBytes": {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x03, 0x82, 0x01, 'x', 0x00}},
	}
	for name, req := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := req.Unmarshal[ext.PasswordModifyRequest](); err == nil {
				t.Errorf("Unmarshal() = %#v, want error", got)
			}
		})
	}
}

func TestPasswordModifyResponse(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		val  ext.PasswordModifyResponse
		wire []byte
	}{
		"NoPassword": {},
		"GeneratedPassword": {
			val:  ext.PasswordModifyResponse{GeneratedPassword: []byte("gen123")},
			wire: []byte{0x30, 0x08, 0x80, 0x06, 'g', 'e', 'n', '1', '2', '3'},
		},
		"EmptyPassword": {
			val:  ext.PasswordModifyResponse{GeneratedPassword: []byte{}},
			wire: []byte{0x30, 0x02, 0x80, 0x00},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wire := &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Value: tc.wire}
			if got, err := tc.val.MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
				t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
			}
			if got, err := wire.Unmarshal[ext.PasswordModifyResponse](); err != nil || !reflect.DeepEqual(got, &tc.val) {
				t.Errorf("Unmarshal() = (%#v, %v), want %#v", got, err, tc.val)
			}
		})
	}

	t.Run("IndefiniteLength", func(t *testing.T) {
		t.Parallel()
		resp := &ldap.ExtendedResponse{Value: []byte{0x30, 0x80, 0x80, 0x03, 'g', 'e', 'n', 0x00, 0x00}}
		if got, err := resp.Unmarshal[ext.PasswordModifyResponse](); err != nil || string(got.GeneratedPassword) != "gen" {
			t.Errorf("Unmarshal() = (%#v, %v), want generated password gen", got, err)
		}
	})

	t.Run("ErrorResult", func(t *testing.T) {
		t.Parallel()
		want := ldap.Result{Code: ldap.ResultUnwillingToPerform, DiagnosticMessage: "policy rejected"}
		_, err := (&ldap.ExtendedResponse{Result: want}).Unmarshal[ext.PasswordModifyResponse]()
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || !reflect.DeepEqual(ldapErr.Result, want) {
			t.Errorf("Unmarshal() error = %#v, want *ldap.Error with %+v", err, want)
		}
	})

	invalid := map[string]*ldap.ExtendedResponse{
		"UnexpectedName": {Name: ext.OIDPasswordModify},
		"EmptyValue":     {Value: []byte{}},
		"EmptySequence":  {Value: []byte{0x30, 0x00}},
		"UnknownTag":     {Value: []byte{0x30, 0x03, 0x81, 0x01, 'x'}},
		"TrailingBytes":  {Value: []byte{0x30, 0x03, 0x80, 0x01, 'x', 0x00}},
	}
	for name, resp := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := resp.Unmarshal[ext.PasswordModifyResponse](); err == nil {
				t.Errorf("Unmarshal() = %#v, want error", got)
			}
		})
	}
}
