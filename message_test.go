package ldap_test

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

type messageWireCase struct {
	msg     ldap.Message
	wire    []byte
	wantErr error
}

var messageWireTests = map[string]messageWireCase{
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
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00},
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
		wire: []byte{
			0x30, 0x1a, 0x02, 0x01, 0x02, 0x60, 0x15, 0x02, 0x01, 0x03,
			0x04, 0x08, 'c', 'n', '=', 'a', 'd', 'm', 'i', 'n',
			0x80, 0x06, 's', 'e', 'c', 'r', 'e', 't',
		},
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
		wire: []byte{
			0x30, 0x16, 0x02, 0x01, 0x03, 0x60, 0x11, 0x02, 0x01, 0x03, 0x04, 0x00,
			0xa3, 0x0a, 0x04, 0x08, 'E', 'X', 'T', 'E', 'R', 'N', 'A', 'L',
		},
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
		wire: []byte{
			0x30, 0x19, 0x02, 0x01, 0x04, 0x60, 0x14, 0x02, 0x01, 0x03, 0x04, 0x00,
			0xa3, 0x0d, 0x04, 0x05, 'P', 'L', 'A', 'I', 'N',
			0x04, 0x04, 0x00, 'u', 0x00, 'p',
		},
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
		wire: []byte{
			0x30, 0x18, 0x02, 0x01, 0x05, 0x60, 0x13, 0x02, 0x01, 0x03, 0x04, 0x00,
			0xa3, 0x0c, 0x04, 0x08, 'E', 'X', 'T', 'E', 'R', 'N', 'A', 'L',
			0x04, 0x00,
		},
	},
	"BindResponseSuccess": {
		msg: ldap.Message{
			ID: 1,
			Op: &ldap.BindResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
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
		wire: []byte{
			0x30, 0x24, 0x02, 0x01, 0x06, 0x61, 0x1f,
			0x0a, 0x01, 0x0e,
			0x04, 0x04, 'd', 'c', '=', 'a',
			0x04, 0x04, 'm', 'o', 'r', 'e',
			0xa3, 0x0a, 0x04, 0x08, 'l', 'd', 'a', 'p', ':', '/', '/', 'a',
			0x87, 0x02, 0xde, 0xad,
		},
	},
	"UnbindRequest": {
		msg: ldap.Message{
			ID: 2,
			Op: &ldap.UnbindRequest{},
		},
		// Standard OpenLDAP UnbindRequest.
		wire: []byte{0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00},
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
		wire: []byte{
			0x30, 0x28, 0x02, 0x01, 0x01, 0x63, 0x23,
			0x04, 0x00,
			0x0a, 0x01, 0x00,
			0x0a, 0x01, 0x00,
			0x02, 0x01, 0x00,
			0x02, 0x01, 0x00,
			0x01, 0x01, 0x00,
			0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
			0x30, 0x03, 0x04, 0x01, '+',
		},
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
		wire: []byte{
			0x30, 0x23, 0x02, 0x01, 0x01, 0x64, 0x1e,
			0x04, 0x04, 'c', 'n', '=', 'a',
			0x30, 0x16,
			0x30, 0x0c, 0x04, 0x02, 'c', 'n', 0x31, 0x06, 0x04, 0x01, 'a', 0x04, 0x01, 'b',
			0x30, 0x06, 0x04, 0x02, 's', 'n', 0x31, 0x00,
		},
	},
	"SearchResultReference": {
		msg: ldap.Message{
			ID: 1,
			Op: &ldap.SearchResultReference{URIs: []ldap.URI{"ldap://a"}},
		},
		wire: []byte{0x30, 0x0f, 0x02, 0x01, 0x01, 0x73, 0x0a, 0x04, 0x08, 'l', 'd', 'a', 'p', ':', '/', '/', 'a'},
	},
	"SearchResultDone": {
		msg: ldap.Message{
			ID: 1,
			Op: &ldap.SearchResultDone{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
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
		wire: []byte{
			0x30, 0x1d, 0x02, 0x01, 0x02, 0x66, 0x18,
			0x04, 0x04, 'c', 'n', '=', 'a',
			0x30, 0x10, 0x30, 0x0e, 0x0a, 0x01, 0x02, 0x30, 0x09, 0x04, 0x02, 's', 'n', 0x31, 0x03, 0x04, 0x01, 'x',
		},
	},
	"ModifyResponse": {
		msg: ldap.Message{
			ID: 2,
			Op: &ldap.ModifyResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x67, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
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
		wire: []byte{
			0x30, 0x18, 0x02, 0x01, 0x03, 0x68, 0x13,
			0x04, 0x04, 'c', 'n', '=', 'a',
			0x30, 0x0b, 0x30, 0x09, 0x04, 0x02, 'c', 'n', 0x31, 0x03, 0x04, 0x01, 'a',
		},
	},
	"AddResponse": {
		msg: ldap.Message{
			ID: 3,
			Op: &ldap.AddResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x03, 0x69, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
	},
	"DelRequest": {
		msg: ldap.Message{
			ID: 4,
			Op: &ldap.DelRequest{Entry: "cn=a"},
		},
		wire: []byte{0x30, 0x09, 0x02, 0x01, 0x04, 0x4a, 0x04, 'c', 'n', '=', 'a'},
	},
	"DelResponse": {
		msg: ldap.Message{
			ID: 4,
			Op: &ldap.DelResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x04, 0x6b, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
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
		wire: []byte{0x30, 0x14, 0x02, 0x01, 0x05, 0x6c, 0x0f, 0x04, 0x04, 'c', 'n', '=', 'a', 0x04, 0x04, 'c', 'n', '=', 'b', 0x01, 0x01, 0xff},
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
		wire: []byte{
			0x30, 0x1a, 0x02, 0x01, 0x06, 0x6c, 0x15,
			0x04, 0x04, 'c', 'n', '=', 'a',
			0x04, 0x04, 'c', 'n', '=', 'b',
			0x01, 0x01, 0x00,
			0x80, 0x04, 'o', 'u', '=', 'x',
		},
	},
	"ModifyDNResponse": {
		msg: ldap.Message{
			ID: 6,
			Op: &ldap.ModifyDNResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x06, 0x6d, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
	},
	"CompareRequest": {
		msg: ldap.Message{
			ID: 7,
			Op: &ldap.CompareRequest{
				Entry: "cn=a",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
			},
		},
		wire: []byte{0x30, 0x14, 0x02, 0x01, 0x07, 0x6e, 0x0f, 0x04, 0x04, 'c', 'n', '=', 'a', 0x30, 0x07, 0x04, 0x02, 'c', 'n', 0x04, 0x01, 'a'},
	},
	"CompareResponse": {
		msg: ldap.Message{
			ID: 7,
			Op: &ldap.CompareResponse{Code: ldap.ResultCompareTrue},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x07, 0x6f, 0x07, 0x0a, 0x01, 0x06, 0x04, 0x00, 0x04, 0x00},
	},
	"AbandonRequest": {
		msg: ldap.Message{
			ID: 7,
			Op: &ldap.AbandonRequest{MessageID: 3},
		},
		wire: []byte{0x30, 0x06, 0x02, 0x01, 0x07, 0x50, 0x01, 0x03},
	},
	"ExtendedRequestStartTLS": {
		msg: ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		},
		// Standard OpenLDAP StartTLS ExtendedRequest.
		wire: append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, ldap.OIDStartTLS...),
	},
	"ExtendedRequestWithValue": {
		msg: ldap.Message{
			ID: 8,
			Op: &ldap.ExtendedRequest{
				Name:  "1.2.3",
				Value: []byte{0x01, 0x02},
			},
		},
		wire: []byte{0x30, 0x10, 0x02, 0x01, 0x08, 0x77, 0x0b, 0x80, 0x05, '1', '.', '2', '.', '3', 0x81, 0x02, 0x01, 0x02},
	},
	"ExtendedResponseStartTLSSuccess": {
		msg: ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedResponse{Code: ldap.ResultSuccess},
		},
		wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
	},
	"NoticeOfDisconnection": {
		msg: ldap.Message{
			ID: 0,
			Op: &ldap.ExtendedResponse{
				Code:              ldap.ResultProtocolError,
				DiagnosticMessage: "bad",
				Name:              ldap.OIDNoticeOfDisconnection,
			},
		},
		wire: append(
			[]byte{0x30, 0x27, 0x02, 0x01, 0x00, 0x78, 0x22, 0x0a, 0x01, 0x02, 0x04, 0x00, 0x04, 0x03, 'b', 'a', 'd', 0x8a, 0x16},
			ldap.OIDNoticeOfDisconnection...,
		),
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
		wire: []byte{
			0x30, 0x1c, 0x02, 0x01, 0x09, 0x78, 0x17,
			0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
			0x8a, 0x05, '1', '.', '2', '.', '3',
			0x8b, 0x07, 'd', 'n', ':', 'c', 'n', '=', 'a',
		},
	},
	"IntermediateResponseEmpty": {
		msg: ldap.Message{
			ID: 10,
			Op: &ldap.IntermediateResponse{},
		},
		wire: []byte{0x30, 0x05, 0x02, 0x01, 0x0a, 0x79, 0x00},
	},
	"IntermediateResponseFull": {
		msg: ldap.Message{
			ID: 11,
			Op: &ldap.IntermediateResponse{
				Name:  "1.2.3",
				Value: []byte{0xaa},
			},
		},
		wire: []byte{0x30, 0x0f, 0x02, 0x01, 0x0b, 0x79, 0x0a, 0x80, 0x05, '1', '.', '2', '.', '3', 0x81, 0x01, 0xaa},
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
		wire: []byte{
			0x30, 0x24, 0x02, 0x01, 0x0c, 0x42, 0x00, 0xa0, 0x1d,
			0x30, 0x05, 0x04, 0x03, '1', '.', '2',
			0x30, 0x0b, 0x04, 0x03, '1', '.', '3', 0x01, 0x01, 0xff, 0x04, 0x01, 0x05,
			0x30, 0x07, 0x04, 0x03, '1', '.', '4', 0x04, 0x00,
		},
	},
}

func TestMessage_Wire(t *testing.T) {
	t.Parallel()

	marshalOnly := map[string]messageWireCase{
		"SimpleAuthNilEncodesEmpty": {
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			},
			wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00},
		},
		"NilOp": {
			msg:     ldap.Message{ID: 1},
			wantErr: &ber.EncodeError{},
		},
		"EmptyReferral": {
			msg:     ldap.Message{ID: 1, Op: &ldap.BindResponse{Code: ldap.ResultReferral, Referral: []ldap.URI{}}},
			wantErr: &ber.EncodeError{},
		},
		"EmptySearchResultReference": {
			msg:     ldap.Message{ID: 1, Op: &ldap.SearchResultReference{}},
			wantErr: &ber.EncodeError{},
		},
	}

	unmarshalOnly := map[string]messageWireCase{
		// RFC 4511 §5.1 BER restrictions enforced by EncodingOptions.
		"IndefiniteLength": {
			wire:    []byte{0x30, 0x80, 0x02, 0x01, 0x02, 0x42, 0x00, 0x00, 0x00},
			wantErr: &tlv.SyntaxError{},
		},
		"ConstructedString": {
			wire:    []byte{0x30, 0x0e, 0x02, 0x01, 0x01, 0x60, 0x09, 0x02, 0x01, 0x03, 0x24, 0x02, 0x04, 0x00, 0x80, 0x00},
			wantErr: &ber.SyntaxError{},
		},
		"BooleanTrueNot0xFF": {
			wire:    []byte{0x30, 0x0f, 0x02, 0x01, 0x01, 0x42, 0x00, 0xa0, 0x08, 0x30, 0x06, 0x04, 0x01, '1', 0x01, 0x01, 0x01},
			wantErr: &ber.SyntaxError{},
		},

		// Schema value and size constraints.
		"NegativeMessageID": {
			wire:    []byte{0x30, 0x05, 0x02, 0x01, 0xff, 0x42, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"MessageIDOverflow": {
			wire:    []byte{0x30, 0x09, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00, 0x42, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"BindVersionZero": {
			wire:    []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x00, 0x04, 0x00, 0x80, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"BindVersion128": {
			wire:    []byte{0x30, 0x0d, 0x02, 0x01, 0x01, 0x60, 0x08, 0x02, 0x02, 0x00, 0x80, 0x04, 0x00, 0x80, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"NegativeAbandonID": {
			wire:    []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x50, 0x01, 0xff},
			wantErr: &ber.StructuralError{},
		},
		"AbandonIDOverflow": {
			wire:    []byte{0x30, 0x0a, 0x02, 0x01, 0x01, 0x50, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"EmptyReferral": {
			wire:    []byte{0x30, 0x0e, 0x02, 0x01, 0x01, 0x61, 0x09, 0x0a, 0x01, 0x0a, 0x04, 0x00, 0x04, 0x00, 0xa3, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"EmptySearchResultReference": {
			wire:    []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x73, 0x00},
			wantErr: &ber.StructuralError{},
		},
		"EmptyAttributeValues": {
			wire:    []byte{0x30, 0x13, 0x02, 0x01, 0x01, 0x68, 0x0e, 0x04, 0x04, 'c', 'n', '=', 'a', 0x30, 0x06, 0x30, 0x04, 0x04, 0x00, 0x31, 0x00},
			wantErr: &ber.StructuralError{},
		},

		// ASN.1 extensibility.
		"UnknownProtocolOp": {
			wire: []byte{0x30, 0x10, 0x02, 0x01, 0x05, 0x5e, 0x02, 0x01, 0x02, 0xa0, 0x07, 0x30, 0x05, 0x04, 0x03, '1', '.', '2'},
			msg: ldap.Message{
				ID:       5,
				Controls: []ldap.Control{{Type: "1.2"}},
			},
		},
		"UnknownAuthenticationChoice": {
			wire: []byte{0x30, 0x0e, 0x02, 0x01, 0x01, 0x60, 0x09, 0x02, 0x01, 0x03, 0x04, 0x00, 0x84, 0x02, 0xab, 0xcd},
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3},
			},
		},
		"UnknownResultCode": {
			wire: []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x63, 0x04, 0x00, 0x04, 0x00},
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindResponse{Code: ldap.ResultCode(99)},
			},
		},
		"UnknownTrailingSequenceFields": {
			wire: []byte{0x30, 0x12, 0x02, 0x01, 0x01, 0x60, 0x0a, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00, 0x89, 0x01, 0xff, 0x81, 0x01, 0xaa},
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte{}}},
			},
		},
	}

	runMarshal := func(t *testing.T, tests map[string]messageWireCase) {
		t.Helper()
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				got, err := ber.Marshal(tc.msg, ldap.EncodingOptions)
				if tc.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) {
						t.Errorf("Marshal() error = %v, want %T", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Marshal() error = %v", err)
				}
				if !bytes.Equal(got, tc.wire) {
					t.Errorf("Marshal() =\n  % x\nwant:\n  % x", got, tc.wire)
				}
			})
		}
	}

	runUnmarshal := func(t *testing.T, tests map[string]messageWireCase) {
		t.Helper()
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got ldap.Message
				err := ber.Unmarshal(tc.wire, &got, ldap.EncodingOptions)
				if tc.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) {
						t.Errorf("Unmarshal() error = %v, want %T", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if !reflect.DeepEqual(got, tc.msg) {
					t.Errorf("Unmarshal() = %#v, want %#v", got, tc.msg)
				}
			})
		}
	}

	t.Run("Marshal", func(t *testing.T) {
		t.Parallel()
		runMarshal(t, messageWireTests)
		runMarshal(t, marshalOnly)
	})
	t.Run("Unmarshal", func(t *testing.T) {
		t.Parallel()
		runUnmarshal(t, messageWireTests)
		runUnmarshal(t, unmarshalOnly)
	})
}

func TestMessageEnum_String(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		v    fmt.Stringer
		want string
	}{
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
