package control

import (
	"errors"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

// OIDPagedResults is the OID of the Simple Paged Results control (RFC 2696).
const OIDPagedResults ldap.OID = "1.2.840.113556.1.4.319"

// PagedResults is the Simple Paged Results control value (RFC 2696).
//
// In a request, Size is the requested page size (0 cancels a paged search) and
// Cookie is empty on the first request or the cookie from the previous
// response. In a response, Size is the estimated total result count (0 if
// unknown) and Cookie is empty when no more pages remain.
type PagedResults struct {
	Size     uint32
	Cookie   []byte
	Critical bool
}

// MarshalControl implements [ldap.ControlMarshaler]. It returns an error if
// Size exceeds 2^31 - 1.
func (p PagedResults) MarshalControl() (ldap.Control, error) {
	val, err := ber.Marshal(pagedResultsValue{
		Size:   p.Size,
		Cookie: p.Cookie,
	}, ldap.EncodingOptions)
	if err != nil {
		return ldap.Control{}, err
	}
	return ldap.Control{
		Type:     OIDPagedResults,
		Critical: p.Critical,
		Value:    val,
	}, nil
}

// UnmarshalControl implements [ldap.ControlUnmarshaler].
func (p *PagedResults) UnmarshalControl(ctrl ldap.Control) error {
	if ctrl.Type != OIDPagedResults {
		return ldap.ErrUnexpectedControl
	}
	if ctrl.Value == nil {
		return errors.New("ldap/control: paged results control requires a value")
	}
	var v pagedResultsValue
	if err := ber.Unmarshal(ctrl.Value, &v); err != nil {
		return err
	}
	*p = PagedResults{
		Size:     v.Size,
		Cookie:   v.Cookie,
		Critical: ctrl.Critical,
	}
	return nil
}

// pagedResultsValue is the BER wire representation of realSearchControlValue
// (RFC 2696, section 2).
type pagedResultsValue struct {
	Size   uint32 `asn1:"value:0..2147483647"`
	Cookie []byte
}
