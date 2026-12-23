// Package ldap implements the Lightweight Directory Access Protocol (LDAP)
// version 3 as specified in RFC 4511.
package ldap

import (
	"strings"

	"codello.dev/asn1"
	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// encodingOptions backs [EncodingOptions] so it converts to [asn1.Option]
// without an allocation.
var encodingOptions = asn1.JoinOptions(
	tlv.RequireDefiniteLength(true),
	ber.RequirePrimitiveStrings(true),
	ber.WithTrueByte(0xFF),
)

// EncodingOptions is an [asn1.Option] that sets the BER encoding options
// required by RFC 4511, section 5.1: definite length encoding, primitive string
// encodings, and 0xFF for BOOLEAN TRUE.
var EncodingOptions asn1.Option = &encodingOptions

// MessageID identifies an LDAP request and its responses (RFC 4511,
// section 4.1.1.1). Valid values are in the range 0 to 2^31 - 1.
type MessageID uint32

// DN is a Distinguished Name in RFC 4514 string form (LDAPDN in RFC 4511,
// section 4.1.3). A DN value can hold text that is not syntactically valid.
type DN string

// RDN is a Relative Distinguished Name in RFC 4514 string form
// (RelativeLDAPDN in RFC 4511, section 4.1.3).
type RDN string

// OID is an Object Identifier in dotted numeric string form (LDAPOID in
// RFC 4511, section 4.1.2).
type OID string

// Well-known LDAP extended operation and notification OIDs defined in RFC 4511.
const (
	// OIDNoticeOfDisconnection is the OID of the Notice of Disconnection
	// unsolicited notification (RFC 4511, section 4.4.1).
	OIDNoticeOfDisconnection OID = "1.3.6.1.4.1.1466.20036"

	// OIDStartTLS is the OID of the StartTLS extended operation (RFC 4511,
	// section 4.14).
	OIDStartTLS OID = "1.3.6.1.4.1.1466.20037"
)

// IsValid reports whether o matches the numericoid syntax of RFC 4512,
// section 1.4.
func (o OID) IsValid() bool {
	if o == "" {
		return false
	}
	dots := 0
	s := string(o)
	for {
		arc, rest, hasDot := strings.Cut(s, ".")
		if !isOIDNumber(arc) {
			return false
		}
		if !hasDot {
			return dots > 0
		}
		dots++
		s = rest
	}
}

// isOIDNumber reports whether s matches the number production of RFC 4512,
// section 1.4: "0", or a non-zero ASCII digit followed by ASCII digits.
func isOIDNumber(s string) bool {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// URI is a Uniform Resource Identifier string (RFC 4511, section 4.1.10).
type URI string

// Control carries extension data on an LDAP [Message] (RFC 4511,
// section 4.1.11).
type Control struct {
	Type        OID
	Criticality bool
	Value       []byte
}

// PartialAttribute holds an attribute description and zero or more values
// (RFC 4511, section 4.1.7).
type PartialAttribute struct {
	Type   string
	Values [][]byte
}

// Attribute holds an attribute description and at least one value (RFC 4511,
// section 4.1.7).
type Attribute struct {
	Type   string
	Values [][]byte
}

// AttributeValueAssertion asserts that an attribute has a specific value
// (RFC 4511, section 4.1.6).
type AttributeValueAssertion struct {
	Attribute string
	Value     []byte
}
