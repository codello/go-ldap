// Package ldap implements the Lightweight Directory Access Protocol (LDAP)
// version 3 as specified in RFC 4511.
//
// Across wire types, optional []byte fields treat nil as absent and a non-nil
// empty slice as an empty value.
package ldap

import (
	"errors"
	"fmt"
	"slices"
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

// EncodingOptions is an [asn1.Option] that configures BER encoding per
// RFC 4511, section 5.1.
var EncodingOptions asn1.Option = &encodingOptions

// MessageID identifies an LDAP request and its responses (RFC 4511,
// section 4.1.1.1). Valid values are in the range 0 to 2^31 - 1.
type MessageID uint32

// OID is an Object Identifier in dotted numeric string form (LDAPOID in
// RFC 4511, section 4.1.2).
type OID string

// URI is a Uniform Resource Identifier string (RFC 4511, section 4.1.10).
type URI string

// Well-known LDAP extended operation and notification OIDs.
const (
	// OIDNoticeOfDisconnection is the OID of the Notice of Disconnection
	// unsolicited notification (RFC 4511, section 4.4.1).
	OIDNoticeOfDisconnection OID = "1.3.6.1.4.1.1466.20036"

	// OIDStartTLS is the OID of the StartTLS extended operation (RFC 4511,
	// section 4.14).
	OIDStartTLS OID = "1.3.6.1.4.1.1466.20037"

	// OIDCancel is the OID of the Cancel extended operation (RFC 3909).
	OIDCancel OID = "1.3.6.1.1.8"
)

// IsValid reports whether o matches the numericoid syntax of RFC 4512,
// section 1.4.
func (o OID) IsValid() bool {
	arcs := 0
	for arc := range strings.SplitSeq(string(o), ".") {
		if !isOIDNumber(arc) {
			return false
		}
		arcs++
	}
	return arcs >= 2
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

// isKeystring reports whether s matches the keystring production of RFC 4512,
// section 1.4: an ASCII letter followed by ASCII letters, digits, or hyphens.
// lower reports whether s contains no uppercase ASCII letters.
func isKeystring(s string) (valid, lower bool) {
	if s == "" {
		return false, false
	}
	lower = true
	for i := range len(s) {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		if i == 0 && !isLower && !isUpper {
			return false, false
		}
		if isUpper {
			lower = false
		} else if !isLower && (c < '0' || c > '9') && c != '-' {
			return false, false
		}
	}
	return true, lower
}

// Control carries extension data on an LDAP [Message] (RFC 4511,
// section 4.1.11).
//
// Control is the wire representation of a control. In most cases using a typed
// control value that implements [ControlMarshaler] and [ControlUnmarshaler]
// will be more convenient. You can then use [LookupControl] and
// [Control.Unmarshal] to find and decode a controls from their wire
// representations.
type Control struct {
	Type     OID
	Critical bool
	Value    []byte
}

// ErrUnexpectedControl is returned by [ControlUnmarshaler.UnmarshalControl]
// when the OID of a [Control] does not match the target control type.
var ErrUnexpectedControl = errors.New("ldap: unexpected control")

// ControlMarshaler is implemented by typed controls that encode to a [Control].
// MarshalControl sets ctrl.Type to the control's OID and ctrl.Critical to the
// control's (default) criticality.
type ControlMarshaler interface {
	MarshalControl() (ctrl Control, err error)
}

// ControlUnmarshaler is implemented by typed controls that decode from a
// [Control]. UnmarshalControl returns [ErrUnexpectedControl] when ctrl does not
// match the target control type, and validates ctrl.Critical and ctrl.Value per
// the control's specification.
type ControlUnmarshaler interface {
	UnmarshalControl(ctrl Control) error
}

// MarshalControl implements [ControlMarshaler]. It returns c unchanged.
func (c Control) MarshalControl() (Control, error) {
	return c, nil
}

// Unmarshal decodes c into a value of type T.
func (c Control) Unmarshal[T any, PT interface {
	*T
	ControlUnmarshaler
}]() (T, error) {
	var v T
	if err := PT(&v).UnmarshalControl(c); err != nil {
		var zero T
		return zero, err
	}
	return v, nil
}

// LookupControl finds and decodes a control of type T in controls. Controls for
// which [ControlUnmarshaler.UnmarshalControl] returns [ErrUnexpectedControl]
// are skipped. LookupControl returns an error if more than one control matches
// or if decoding fails.
func LookupControl[T any, PT interface {
	*T
	ControlUnmarshaler
}](controls []Control) (T, bool, error) {
	var zero, result T
	var ok bool
	for _, ctrl := range controls {
		var v T
		err := PT(&v).UnmarshalControl(ctrl)
		if errors.Is(err, ErrUnexpectedControl) {
			continue
		}
		if err != nil {
			return zero, false, err
		}
		if ok {
			return zero, false, fmt.Errorf("ldap: duplicate control %s", ctrl.Type)
		}
		result = v
		ok = true
	}
	return result, ok, nil
}

// CheckCriticalControls reports whether every critical control in controls has
// an OID listed in supported. If an unsupported critical control is present, it
// returns an [*Error] with [ResultUnavailableCriticalExtension].
func CheckCriticalControls(controls []Control, supported ...OID) error {
	for _, ctrl := range controls {
		if !ctrl.Critical {
			continue
		}
		if !slices.Contains(supported, ctrl.Type) {
			return Errorf(ResultUnavailableCriticalExtension, "unsupported critical control %s", ctrl.Type)
		}
	}
	return nil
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
