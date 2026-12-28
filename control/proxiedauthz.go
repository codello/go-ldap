package control

import (
	"errors"

	"codello.dev/ldap"
)

// OIDProxiedAuthz is the OID of the Proxied Authorization v2 control
// (RFC 4370).
const OIDProxiedAuthz ldap.OID = "2.16.840.1.113730.3.4.18"

// ResultAuthorizationDenied is the result code returned when the server
// refuses to assume the requested authorization identity (RFC 4370, section 3).
const ResultAuthorizationDenied ldap.ResultCode = 123

// ProxiedAuthz is the Proxied Authorization v2 request control (RFC 4370,
// section 3). The zero value represents an anonymous authorization identity.
type ProxiedAuthz struct {
	AuthzID ldap.AuthzID
}

// MarshalControl implements [ldap.ControlMarshaler]. The returned control
// always has Critical set to true per RFC 4370, section 3.
func (p ProxiedAuthz) MarshalControl() (ldap.Control, error) {
	val := []byte{}
	if !p.AuthzID.IsAnonymous() {
		val = []byte(p.AuthzID.String())
	}
	return ldap.Control{
		Type:     OIDProxiedAuthz,
		Critical: true,
		Value:    val,
	}, nil
}

// UnmarshalControl implements [ldap.ControlUnmarshaler]. It returns an error
// if ctrl.Critical is false, ctrl.Value is nil, or the authorization identity
// is invalid.
func (p *ProxiedAuthz) UnmarshalControl(ctrl ldap.Control) error {
	if ctrl.Type != OIDProxiedAuthz {
		return ldap.ErrUnexpectedControl
	}
	if !ctrl.Critical {
		return errors.New("ldap/control: proxied authorization control must be critical")
	}
	if ctrl.Value == nil {
		return errors.New("ldap/control: proxied authorization control requires a value")
	}
	id, err := ldap.ParseAuthzID(string(ctrl.Value))
	if err != nil {
		return err
	}
	p.AuthzID = id
	return nil
}
