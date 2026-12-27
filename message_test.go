package ldap_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestMessage_WireRoundTrip(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		msg  ldap.Message
		wire string
	}{
		"AnonymousSimpleBind": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{
					Version:        3,
					Name:           "",
					Authentication: &ldap.SimpleAuth{Password: []byte{}},
				},
			},
			// Captured standard OpenLDAP anonymous v3 BindRequest.
			wire: "30 0c 02 01 01 60 07 02 01 03 04 00 80 00",
		},
		"SimpleBindWithPassword": {
			msg: ldap.Message{
				ID: 2,
				Op: &ldap.BindRequest{
					Version:        3,
					Name:           "cn=admin",
					Authentication: &ldap.SimpleAuth{Password: []byte("secret")},
				},
			},
			wire: "30 1a 02 01 02 60 15 02 01 03 04 08 636e3d61646d696e 80 06 736563726574",
		},
		"SASLBindNoCredentials": {
			msg: ldap.Message{
				ID: 3,
				Op: &ldap.BindRequest{
					Version: 3,
					Authentication: &ldap.SASLCredentials{
						Mechanism: "EXTERNAL",
					},
				},
			},
			wire: "30 16 02 01 03 60 11 02 01 03 04 00 a3 0a 04 08 45585445524e414c",
		},
		"SASLBindWithCredentials": {
			msg: ldap.Message{
				ID: 4,
				Op: &ldap.BindRequest{
					Version: 3,
					Authentication: &ldap.SASLCredentials{
						Mechanism:   "PLAIN",
						Credentials: []byte{0x00, 'u', 0x00, 'p'},
					},
				},
			},
			wire: "30 19 02 01 04 60 14 02 01 03 04 00 a3 0d 04 05 504c41494e 04 04 00750070",
		},
		"SASLBindEmptyCredentials": {
			msg: ldap.Message{
				ID: 5,
				Op: &ldap.BindRequest{
					Version: 3,
					Authentication: &ldap.SASLCredentials{
						Mechanism:   "EXTERNAL",
						Credentials: []byte{},
					},
				},
			},
			wire: "30 18 02 01 05 60 13 02 01 03 04 00 a3 0c 04 08 45585445524e414c 04 00",
		},
		"BindResponseSuccess": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 01 61 07 0a 01 00 04 00 04 00",
		},
		"BindResponseFull": {
			msg: ldap.Message{
				ID: 6,
				Op: &ldap.BindResponse{
					Code:              ldap.ResultSASLBindInProgress,
					MatchedDN:         "dc=a",
					DiagnosticMessage: "more",
					Referral:          []ldap.URI{"ldap://a"},
					ServerSASLCreds:   []byte{0xde, 0xad},
				},
			},
			wire: "30 24 02 01 06 61 1f" +
				" 0a 01 0e" +
				" 04 04 64633d61" +
				" 04 04 6d6f7265" +
				" a3 0a 04 08 6c6461703a2f2f61" +
				" 87 02 dead",
		},
		"UnbindRequest": {
			msg: ldap.Message{
				ID: 2,
				Op: &ldap.UnbindRequest{},
			},
			// Standard OpenLDAP UnbindRequest.
			wire: "30 05 02 01 02 42 00",
		},
		"SearchRequestRootDSE": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject:   "",
					Scope:        ldap.ScopeBaseObject,
					DerefAliases: ldap.DerefNever,
					Filter:       &filter.Present{Attribute: "objectClass"},
					Attributes:   []string{"+"},
				},
			},
			wire: "30 28 02 01 01 63 23" +
				" 04 00" +
				" 0a 01 00" +
				" 0a 01 00" +
				" 02 01 00" +
				" 02 01 00" +
				" 01 01 00" +
				" 87 0b 6f626a656374436c617373" +
				" 30 03 04 01 2b",
		},
		"SearchResultEntry": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchResultEntry{
					ObjectName: "cn=a",
					Attributes: []ldap.PartialAttribute{
						{Type: "cn", Values: [][]byte{[]byte("a"), []byte("b")}},
						{Type: "sn", Values: [][]byte{}},
					},
				},
			},
			wire: "30 23 02 01 01 64 1e" +
				" 04 04 636e3d61" +
				" 30 16" +
				" 30 0c 04 02 636e 31 06 04 01 61 04 01 62" +
				" 30 06 04 02 736e 31 00",
		},
		"SearchResultReference": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchResultReference{URIs: []ldap.URI{"ldap://a"}},
			},
			wire: "30 0f 02 01 01 73 0a 04 08 6c6461703a2f2f61",
		},
		"SearchResultDone": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchResultDone{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 01 65 07 0a 01 00 04 00 04 00",
		},
		"ModifyRequest": {
			msg: ldap.Message{
				ID: 2,
				Op: &ldap.ModifyRequest{
					Object: "cn=a",
					Changes: []ldap.ModifyChange{
						{
							Operation:    ldap.ModifyReplace,
							Modification: ldap.PartialAttribute{Type: "sn", Values: [][]byte{[]byte("x")}},
						},
					},
				},
			},
			wire: "30 1d 02 01 02 66 18" +
				" 04 04 636e3d61" +
				" 30 10 30 0e 0a 01 02 30 09 04 02 736e 31 03 04 01 78",
		},
		"ModifyResponse": {
			msg: ldap.Message{
				ID: 2,
				Op: &ldap.ModifyResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 02 67 07 0a 01 00 04 00 04 00",
		},
		"AddRequest": {
			msg: ldap.Message{
				ID: 3,
				Op: &ldap.AddRequest{
					Entry: "cn=a",
					Attributes: []ldap.Attribute{
						{Type: "cn", Values: [][]byte{[]byte("a")}},
					},
				},
			},
			wire: "30 18 02 01 03 68 13" +
				" 04 04 636e3d61" +
				" 30 0b 30 09 04 02 636e 31 03 04 01 61",
		},
		"AddResponse": {
			msg: ldap.Message{
				ID: 3,
				Op: &ldap.AddResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 03 69 07 0a 01 00 04 00 04 00",
		},
		"DelRequest": {
			msg: ldap.Message{
				ID: 4,
				Op: &ldap.DelRequest{Entry: "cn=a"},
			},
			wire: "30 09 02 01 04 4a 04 636e3d61",
		},
		"DelResponse": {
			msg: ldap.Message{
				ID: 4,
				Op: &ldap.DelResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 04 6b 07 0a 01 00 04 00 04 00",
		},
		"ModifyDNRequest": {
			msg: ldap.Message{
				ID: 5,
				Op: &ldap.ModifyDNRequest{
					Entry:        "cn=a",
					NewRDN:       "cn=b",
					DeleteOldRDN: true,
				},
			},
			wire: "30 14 02 01 05 6c 0f 04 04 636e3d61 04 04 636e3d62 01 01 ff",
		},
		"ModifyDNRequestWithSuperior": {
			msg: ldap.Message{
				ID: 6,
				Op: &ldap.ModifyDNRequest{
					Entry:       "cn=a",
					NewRDN:      "cn=b",
					NewSuperior: new("ou=x"),
				},
			},
			wire: "30 1a 02 01 06 6c 15 04 04 636e3d61 04 04 636e3d62 01 01 00 80 04 6f753d78",
		},
		"ModifyDNResponse": {
			msg: ldap.Message{
				ID: 6,
				Op: &ldap.ModifyDNResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 06 6d 07 0a 01 00 04 00 04 00",
		},
		"CompareRequest": {
			msg: ldap.Message{
				ID: 7,
				Op: &ldap.CompareRequest{
					Entry: "cn=a",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
				},
			},
			wire: "30 14 02 01 07 6e 0f 04 04 636e3d61 30 07 04 02 636e 04 01 61",
		},
		"CompareResponse": {
			msg: ldap.Message{
				ID: 7,
				Op: &ldap.CompareResponse{Code: ldap.ResultCompareTrue},
			},
			wire: "30 0c 02 01 07 6f 07 0a 01 06 04 00 04 00",
		},
		"AbandonRequest": {
			msg: ldap.Message{
				ID: 7,
				Op: &ldap.AbandonRequest{MessageID: 3},
			},
			wire: "30 06 02 01 07 50 01 03",
		},
		"ExtendedRequestStartTLS": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.ExtendedRequest{
					Name: "1.3.6.1.4.1.1466.20037",
				},
			},
			// Standard OpenLDAP StartTLS ExtendedRequest.
			wire: "30 1d 02 01 01 77 18 80 16 312e332e362e312e342e312e313436362e3230303337",
		},
		"ExtendedRequestWithValue": {
			msg: ldap.Message{
				ID: 8,
				Op: &ldap.ExtendedRequest{
					Name:  "1.2.3",
					Value: []byte{0x01, 0x02},
				},
			},
			wire: "30 10 02 01 08 77 0b 80 05 312e322e33 81 02 0102",
		},
		"ExtendedResponseStartTLSSuccess": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.ExtendedResponse{Code: ldap.ResultSuccess},
			},
			wire: "30 0c 02 01 01 78 07 0a 01 00 04 00 04 00",
		},
		"NoticeOfDisconnection": {
			msg: ldap.Message{
				ID: 0,
				Op: &ldap.ExtendedResponse{
					Code:              ldap.ResultProtocolError,
					DiagnosticMessage: "bad",
					Name:              "1.3.6.1.4.1.1466.20036",
				},
			},
			wire: "30 27 02 01 00 78 22" +
				" 0a 01 02" +
				" 04 00" +
				" 04 03 626164" +
				" 8a 16 312e332e362e312e342e312e313436362e3230303336",
		},
		"ExtendedResponseWithNameAndValue": {
			msg: ldap.Message{
				ID: 9,
				Op: &ldap.ExtendedResponse{
					Code:  ldap.ResultSuccess,
					Name:  "1.2.3",
					Value: []byte("dn:cn=a"),
				},
			},
			wire: "30 1c 02 01 09 78 17" +
				" 0a 01 00 04 00 04 00" +
				" 8a 05 312e322e33" +
				" 8b 07 646e3a636e3d61",
		},
		"IntermediateResponseEmpty": {
			msg: ldap.Message{
				ID: 10,
				Op: &ldap.IntermediateResponse{},
			},
			wire: "30 05 02 01 0a 79 00",
		},
		"IntermediateResponseFull": {
			msg: ldap.Message{
				ID: 11,
				Op: &ldap.IntermediateResponse{
					Name:  "1.2.3",
					Value: []byte{0xaa},
				},
			},
			wire: "30 0f 02 01 0b 79 0a 80 05 312e322e33 81 01 aa",
		},
		"MessageWithControls": {
			msg: ldap.Message{
				ID: 12,
				Op: &ldap.UnbindRequest{},
				Controls: []ldap.Control{
					{Type: "1.2"},
					{Type: "1.3", Criticality: true, Value: []byte{0x05}},
					{Type: "1.4", Value: []byte{}},
				},
			},
			wire: "30 24 02 01 0c 42 00 a0 1d" +
				" 30 05 04 03 312e32" +
				" 30 0b 04 03 312e33 01 01 ff 04 01 05" +
				" 30 07 04 03 312e34 04 00",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := mustHex(t, tc.wire)

			got, err := ber.Marshal(tc.msg, ldap.EncodingOptions)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Marshal() =\n  % x\nwant:\n  % x", got, want)
			}

			var decoded ldap.Message
			if err := ber.Unmarshal(want, &decoded, ldap.EncodingOptions); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(decoded, tc.msg) {
				t.Errorf("Unmarshal() = %#v, want %#v", decoded, tc.msg)
			}
		})
	}

	t.Run("SimpleAuthNilEncodesEmpty", func(t *testing.T) {
		t.Parallel()
		msg := ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{
				Version:        3,
				Authentication: &ldap.SimpleAuth{},
			},
		}
		got, err := ber.Marshal(msg, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal() error = %v", err)
		}
		want := mustHex(t, "30 0c 02 01 01 60 07 02 01 03 04 00 80 00")
		if !bytes.Equal(got, want) {
			t.Errorf("Marshal() = % x, want % x", got, want)
		}
	})
}

func TestMessage_BERProfile(t *testing.T) {
	t.Parallel()

	accepted := map[string]struct {
		wire string
		want ldap.Message
	}{
		// UnbindRequest with long-form definite length 0x81 0x05 (RFC 4511 §5.1).
		"NonMinimalDefiniteLength": {
			wire: "30 81 05 02 01 02 42 00",
			want: ldap.Message{ID: 2, Op: &ldap.UnbindRequest{}},
		},
		"ExplicitDefaultCriticalityFalse": {
			wire: "30 0f 02 01 01 42 00 a0 08 30 06 04 01 31 01 01 00",
			want: ldap.Message{
				ID:       1,
				Op:       &ldap.UnbindRequest{},
				Controls: []ldap.Control{{Type: "1"}},
			},
		},
	}
	for name, tc := range accepted {
		t.Run("Accepted/"+name, func(t *testing.T) {
			t.Parallel()
			var got ldap.Message
			if err := ber.Unmarshal(mustHex(t, tc.wire), &got, ldap.EncodingOptions); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Unmarshal() = %#v, want %#v", got, tc.want)
			}
		})
	}

	rejected := map[string]string{
		// Indefinite length on outer SEQUENCE.
		"IndefiniteLength": "30 80 02 01 02 42 00 00 00",
		// Constructed OCTET STRING for BindRequest.name.
		"ConstructedString": "30 0e 02 01 01 60 09 02 01 03 24 02 04 00 80 00",
		// BOOLEAN TRUE encoded as 0x01 instead of 0xFF in Control.criticality.
		"BooleanTrueNot0xFF": "30 0f 02 01 01 42 00 a0 08 30 06 04 01 31 01 01 01",
	}
	for name, hexWire := range rejected {
		t.Run("Rejected/"+name, func(t *testing.T) {
			t.Parallel()
			var msg ldap.Message
			if err := ber.Unmarshal(mustHex(t, hexWire), &msg, ldap.EncodingOptions); err == nil {
				t.Errorf("Unmarshal() = nil, want error")
			}
		})
	}
}

func TestMessage_Constraints(t *testing.T) {
	t.Parallel()

	encodeRejected := map[string]ldap.Message{
		"MessageIDOverflow": {ID: 1 << 31, Op: &ldap.UnbindRequest{}},
		"BindVersionZero":   {ID: 1, Op: &ldap.BindRequest{Version: 0, Authentication: &ldap.SimpleAuth{}}},
		"BindVersion128":    {ID: 1, Op: &ldap.BindRequest{Version: 128, Authentication: &ldap.SimpleAuth{}}},
		"AbandonIDOverflow": {ID: 1, Op: &ldap.AbandonRequest{MessageID: 1 << 31}},
		"EmptyReferral": {
			ID: 1,
			Op: &ldap.BindResponse{Code: ldap.ResultReferral, Referral: []ldap.URI{}},
		},
		"EmptySearchResultReference": {
			ID: 1,
			Op: &ldap.SearchResultReference{},
		},
		"EmptyAttributeValues": {
			ID: 1,
			Op: &ldap.AddRequest{
				Entry:      "cn=a",
				Attributes: []ldap.Attribute{{Type: "cn"}},
			},
		},
	}
	for name, msg := range encodeRejected {
		t.Run("EncodeRejected/"+name, func(t *testing.T) {
			t.Parallel()
			if _, err := ber.Marshal(msg, ldap.EncodingOptions); err == nil {
				t.Error("Marshal() = nil, want constraint error")
			}
		})
	}

	decodeRejected := map[string]string{
		// MessageID = -1
		"NegativeMessageID": "30 05 02 01 ff 42 00",
		// MessageID = 2147483648 (2^31)
		"MessageIDOverflow": "30 09 02 05 0080000000 42 00",
		// BindRequest version = 0
		"BindVersionZero": "30 0c 02 01 01 60 07 02 01 00 04 00 80 00",
		// BindRequest version = 128
		"BindVersion128": "30 0d 02 01 01 60 08 02 02 0080 04 00 80 00",
		// AbandonRequest = -1
		"NegativeAbandonID": "30 06 02 01 01 50 01 ff",
		// Empty Referral SEQUENCE ([3] length 0)
		"EmptyReferral": "30 0e 02 01 01 61 09 0a 01 0a 04 00 04 00 a3 00",
		// Empty SearchResultReference ([APPLICATION 19] length 0)
		"EmptySearchResultReference": "30 05 02 01 01 73 00",
		// AddRequest with Attribute having empty vals SET
		"EmptyAttributeValues": "30 13 02 01 01 68 0e 04 04 636e3d61 30 06 30 04 04 00 31 00",
	}
	for name, hexWire := range decodeRejected {
		t.Run("DecodeRejected/"+name, func(t *testing.T) {
			t.Parallel()
			var msg ldap.Message
			if err := ber.Unmarshal(mustHex(t, hexWire), &msg, ldap.EncodingOptions); err == nil {
				t.Error("Unmarshal() = nil, want constraint error")
			}
		})
	}
}

func TestMessage_Extensibility(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		wire string
		want ldap.Message
	}{
		"UnknownProtocolOp": {
			// [APPLICATION 30] (0x5e) unknown op followed by a Control.
			wire: "30 10 02 01 05 5e 02 01 02 a0 07 30 05 04 03 312e32",
			want: ldap.Message{
				ID:       5,
				Controls: []ldap.Control{{Type: "1.2"}},
			},
		},
		"UnknownAuthenticationChoice": {
			// AuthenticationChoice with unknown [4] tag (0x84).
			wire: "30 0e 02 01 01 60 09 02 01 03 04 00 84 02 abcd",
			want: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3},
			},
		},
		"UnknownResultCode": {
			// BindResponse with unknown resultCode 99 (0x63).
			wire: "30 0c 02 01 01 61 07 0a 01 63 04 00 04 00",
			want: ldap.Message{
				ID: 1,
				Op: &ldap.BindResponse{Code: ldap.ResultCode(99)},
			},
		},
		"UnknownTrailingSequenceFields": {
			// Trailing unknown extension field [9] on BindRequest and [1] on LDAPMessage.
			wire: "30 12 02 01 01 60 0a 02 01 03 04 00 80 00 89 01 ff 81 01 aa",
			want: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte{}}},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got ldap.Message
			if err := ber.Unmarshal(mustHex(t, tc.wire), &got, ldap.EncodingOptions); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Unmarshal() = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestEnumString(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		v    fmt.Stringer
		want string
	}{
		"ResultSuccess":       {ldap.ResultSuccess, "success"},
		"ResultNoSuchObject":  {ldap.ResultNoSuchObject, "noSuchObject"},
		"ResultCodeGap":       {ldap.ResultCode(9), "ResultCode(9)"},
		"ResultCodeUnknown":   {ldap.ResultCode(99), "ResultCode(99)"},
		"ResultCodeNegative":  {ldap.ResultCode(-1), "ResultCode(-1)"},
		"ScopeBaseObject":     {ldap.ScopeBaseObject, "baseObject"},
		"ScopeSingleLevel":    {ldap.ScopeSingleLevel, "singleLevel"},
		"ScopeWholeSubtree":   {ldap.ScopeWholeSubtree, "wholeSubtree"},
		"ScopeUnknown":        {ldap.SearchScope(9), "SearchScope(9)"},
		"DerefNever":          {ldap.DerefNever, "neverDerefAliases"},
		"DerefInSearching":    {ldap.DerefInSearching, "derefInSearching"},
		"DerefFindingBaseObj": {ldap.DerefFindingBaseObj, "derefFindingBaseObj"},
		"DerefAlways":         {ldap.DerefAlways, "derefAlways"},
		"DerefUnknown":        {ldap.DerefAliases(9), "DerefAliases(9)"},
		"ModifyAdd":           {ldap.ModifyAdd, "add"},
		"ModifyDelete":        {ldap.ModifyDelete, "delete"},
		"ModifyReplace":       {ldap.ModifyReplace, "replace"},
		"ModifyUnknown":       {ldap.ModifyOperation(9), "ModifyOperation(9)"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.v.String(); got != tc.want {
				t.Errorf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestError_Error(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  *ldap.Error
		want string
	}{
		"WithDiagnostic": {
			err:  &ldap.Error{Code: ldap.ResultInvalidCredentials, DiagnosticMessage: "wrong password"},
			want: "ldap: invalidCredentials (49): wrong password",
		},
		"WithoutDiagnostic": {
			err:  &ldap.Error{Code: ldap.ResultProtocolError},
			want: "ldap: protocolError (2)",
		},
		"UnknownCode": {
			err:  &ldap.Error{Code: ldap.ResultCode(99)},
			want: "ldap: ResultCode(99) (99)",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorf(t *testing.T) {
	t.Parallel()

	err := ldap.Errorf(ldap.ResultInvalidCredentials, "bad password for %s", "alice")
	ldapErr, ok := errors.AsType[*ldap.Error](err)
	if !ok {
		t.Fatalf("Errorf() returned %T, want *ldap.Error", err)
	}
	want := ldap.Result{
		Code:              ldap.ResultInvalidCredentials,
		DiagnosticMessage: "bad password for alice",
	}
	if !reflect.DeepEqual(ldapErr.Result, want) {
		t.Errorf("Result = %+v, want %+v", ldapErr.Result, want)
	}
}

func TestResult_WireRoundTrip(t *testing.T) {
	t.Parallel()

	want := ldap.Result{
		Code:              ldap.ResultNoSuchObject,
		MatchedDN:         "dc=example",
		DiagnosticMessage: "missing",
	}
	b, err := ber.Marshal(want, ldap.EncodingOptions)
	if err != nil {
		t.Fatalf("Marshal(Result) error = %v", err)
	}
	var got ldap.Result
	if err := ber.Unmarshal(b, &got, ldap.EncodingOptions); err != nil {
		t.Fatalf("Unmarshal(Result) error = %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Unmarshal(Result) = %#v, want %#v", got, want)
	}
}

func TestOID_IsValid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		oid  ldap.OID
		want bool
	}{
		"StartTLS":     {"1.3.6.1.4.1.1466.20037", true},
		"TwoArcs":      {"1.2", true},
		"ZeroArcs":     {"0.0", true},
		"MiddleZero":   {"1.0.2", true},
		"LargeUUIDArc": {"2.25.329800735698586629295641978511506172918", true},
		"Empty":        {"", false},
		"SingleArc":    {"1", false},
		"LeadingZero":  {"01.2", false},
		"DoubleZero":   {"1.00", false},
		"LeadingDot":   {".1.2", false},
		"TrailingDot":  {"1.2.", false},
		"EmptyArc":     {"1..2", false},
		"NonDigit":     {"1.2a", false},
		"Whitespace":   {" 1.2", false},
		"Negative":     {"-1.2", false},
		"PlusSign":     {"+1.2", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.oid.IsValid(); got != tc.want {
				t.Errorf("OID(%q).IsValid() = %t, want %t", tc.oid, got, tc.want)
			}
		})
	}
}
