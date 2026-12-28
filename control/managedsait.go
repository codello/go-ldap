package control

import (
	"errors"

	"codello.dev/ldap"
)

// OIDManageDsaIT is the OID of the ManageDsaIT control (RFC 3296).
const OIDManageDsaIT ldap.OID = "2.16.840.1.113730.3.4.2"

// ManageDsaIT is the ManageDsaIT request control (RFC 3296, section 3).
type ManageDsaIT struct {
	Critical bool
}

// MarshalControl implements [ldap.ControlMarshaler].
func (m ManageDsaIT) MarshalControl() (ldap.Control, error) {
	return ldap.Control{
		Type:     OIDManageDsaIT,
		Critical: m.Critical,
	}, nil
}

// UnmarshalControl implements [ldap.ControlUnmarshaler].
func (m *ManageDsaIT) UnmarshalControl(ctrl ldap.Control) error {
	if ctrl.Type != OIDManageDsaIT {
		return ldap.ErrUnexpectedControl
	}
	if ctrl.Value != nil {
		return errors.New("ldap/control: ManageDsaIT control must not have a value")
	}
	m.Critical = ctrl.Critical
	return nil
}
