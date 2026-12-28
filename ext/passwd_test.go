package ext_test

import (
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/ext"
)

func TestPasswordModify_Request(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		testExtendedRoundTrip(t, map[string]extendedRoundTripCase[ext.PasswordModifyRequest, ldap.ExtendedRequest]{
			"AllNilOmitsValue": {
				in:   ext.PasswordModifyRequest{},
				wire: ldap.ExtendedRequest{Name: ext.OIDPasswordModify},
			},
			"AllFields": {
				in: ext.PasswordModifyRequest{
					UserIdentity: []byte("uid=alice"),
					OldPassword:  []byte("old"),
					NewPassword:  []byte("new"),
				},
				wire: ldap.ExtendedRequest{
					Name: ext.OIDPasswordModify,
					Value: []byte{
						0x30, 0x15,
						0x80, 0x09, 'u', 'i', 'd', '=', 'a', 'l', 'i', 'c', 'e',
						0x81, 0x03, 'o', 'l', 'd',
						0x82, 0x03, 'n', 'e', 'w',
					},
				},
			},
			"OnlyNewPassword": {
				in: ext.PasswordModifyRequest{NewPassword: []byte("secret")},
				wire: ldap.ExtendedRequest{
					Name:  ext.OIDPasswordModify,
					Value: []byte{0x30, 0x08, 0x82, 0x06, 's', 'e', 'c', 'r', 'e', 't'},
				},
			},
			"EmptyNewPasswordDistinguishedFromAbsent": {
				in: ext.PasswordModifyRequest{NewPassword: []byte{}},
				wire: ldap.ExtendedRequest{
					Name:  ext.OIDPasswordModify,
					Value: []byte{0x30, 0x02, 0x82, 0x00},
				},
			},
		})
	})

	t.Run("UnmarshalIndefiniteLengthBER", func(t *testing.T) {
		t.Parallel()

		raw := &ldap.ExtendedRequest{
			Name:  ext.OIDPasswordModify,
			Value: []byte{0x30, 0x80, 0x82, 0x01, 'x', 0x00, 0x00},
		}
		got, err := raw.Unmarshal[ext.PasswordModifyRequest]()
		if err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		want := ext.PasswordModifyRequest{NewPassword: []byte("x")}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("Unmarshal() = %#v, want %#v", *got, want)
		}
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testExtendedUnmarshalErrors[ext.PasswordModifyRequest](t, map[string]*ldap.ExtendedRequest{
			"Nil":           nil,
			"WrongOID":      {Name: "1.2.3.4"},
			"EmptyValue":    {Name: ext.OIDPasswordModify, Value: []byte{}},
			"EmptySequence": {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x00}},
			"BadBER":        {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x05, 0x80}},
			"UnknownTag":    {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x03, 0x83, 0x01, 'x'}},
			"TrailingBytes": {Name: ext.OIDPasswordModify, Value: []byte{0x30, 0x03, 0x82, 0x01, 'x', 0x00}},
		})
	})
}

func TestPasswordModify_Response(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		testExtendedRoundTrip(t, map[string]extendedRoundTripCase[ext.PasswordModifyResponse, ldap.ExtendedResponse]{
			"AbsentGeneratedPassword": {
				in:   ext.PasswordModifyResponse{},
				wire: ldap.ExtendedResponse{Code: ldap.ResultSuccess},
			},
			"WithGeneratedPassword": {
				in: ext.PasswordModifyResponse{GeneratedPassword: []byte("gen123")},
				wire: ldap.ExtendedResponse{
					Code:  ldap.ResultSuccess,
					Value: []byte{0x30, 0x08, 0x80, 0x06, 'g', 'e', 'n', '1', '2', '3'},
				},
			},
			"EmptyGeneratedPassword": {
				in: ext.PasswordModifyResponse{GeneratedPassword: []byte{}},
				wire: ldap.ExtendedResponse{
					Code:  ldap.ResultSuccess,
					Value: []byte{0x30, 0x02, 0x80, 0x00},
				},
			},
		})
	})

	t.Run("UnmarshalIndefiniteLengthBER", func(t *testing.T) {
		t.Parallel()

		raw := &ldap.ExtendedResponse{
			Code:  ldap.ResultSuccess,
			Value: []byte{0x30, 0x80, 0x80, 0x03, 'g', 'e', 'n', 0x00, 0x00},
		}
		got, err := raw.Unmarshal[ext.PasswordModifyResponse]()
		if err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		want := ext.PasswordModifyResponse{GeneratedPassword: []byte("gen")}
		if !reflect.DeepEqual(*got, want) {
			t.Errorf("Unmarshal() = %#v, want %#v", *got, want)
		}
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testExtendedUnmarshalErrors[ext.PasswordModifyResponse](t, map[string]*ldap.ExtendedResponse{
			"Nil":            nil,
			"NonSuccess":     {Code: ldap.ResultInsufficientAccessRights},
			"UnexpectedName": {Code: ldap.ResultSuccess, Name: ext.OIDPasswordModify},
			"EmptyValue":     {Code: ldap.ResultSuccess, Value: []byte{}},
			"EmptySequence":  {Code: ldap.ResultSuccess, Value: []byte{0x30, 0x00}},
			"BadBER":         {Code: ldap.ResultSuccess, Value: []byte{0x30, 0x03, 0x80}},
			"UnknownTag":     {Code: ldap.ResultSuccess, Value: []byte{0x30, 0x03, 0x81, 0x01, 'x'}},
			"TrailingBytes":  {Code: ldap.ResultSuccess, Value: []byte{0x30, 0x03, 0x80, 0x01, 'x', 0x00}},
		})
	})

	t.Run("NonSuccessReturnsLDAPError", func(t *testing.T) {
		t.Parallel()
		testExtendedNonSuccessError[ext.PasswordModifyResponse](t, ldap.Result{
			Code:              ldap.ResultUnwillingToPerform,
			DiagnosticMessage: "policy rejected",
		})
	})
}
