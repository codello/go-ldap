package control

import (
	"errors"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

// OIDSubentries is the OID of the LDAP Subentries control (RFC 3672).
const OIDSubentries ldap.OID = "1.3.6.1.4.1.4203.1.10.1"

// Subentries is the LDAP Subentries request control (RFC 3672, section 3).
// When Visible is true, subentries are visible and normal entries are not.
type Subentries struct {
	Visible  bool
	Critical bool
}

// MarshalControl implements [ldap.ControlMarshaler].
func (s Subentries) MarshalControl() (ldap.Control, error) {
	val, err := ber.Marshal(s.Visible, ldap.EncodingOptions)
	if err != nil {
		return ldap.Control{}, err
	}
	return ldap.Control{
		Type:     OIDSubentries,
		Critical: s.Critical,
		Value:    val,
	}, nil
}

// UnmarshalControl implements [ldap.ControlUnmarshaler].
func (s *Subentries) UnmarshalControl(ctrl ldap.Control) error {
	if ctrl.Type != OIDSubentries {
		return ldap.ErrUnexpectedControl
	}
	if ctrl.Value == nil {
		return errors.New("ldap/control: subentries control requires a value")
	}
	var visible bool
	if err := ber.Unmarshal(ctrl.Value, &visible, ldap.EncodingOptions); err != nil {
		return err
	}
	s.Visible = visible
	s.Critical = ctrl.Critical
	return nil
}
