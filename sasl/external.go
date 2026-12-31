package sasl

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"codello.dev/ldap"
)

// External holds credentials for the SASL EXTERNAL mechanism (RFC 4422,
// appendix A).
//
// A zero AuthzID indicates that no authorization identity is specified and the
// server should derive it from the external authentication layer (RFC 4422,
// appendix A.1).
type External struct {
	AuthzID ldap.AuthzID
}

// MarshalSASL encodes e as [*ldap.SASLCredentials] per RFC 4422, appendix A.
// A zero AuthzID produces an empty non-nil slice ([]byte{}).
func (e External) MarshalSASL() (*ldap.SASLCredentials, error) {
	if e.AuthzID.IsAnonymous() {
		return &ldap.SASLCredentials{
			Mechanism:   MechanismExternal,
			Credentials: []byte{},
		}, nil
	}
	raw := e.AuthzID.String()
	if !utf8.ValidString(raw) {
		return nil, errors.New("ldap/sasl: invalid EXTERNAL authzId")
	}
	return &ldap.SASLCredentials{
		Mechanism:   MechanismExternal,
		Credentials: []byte(raw),
	}, nil
}

// UnmarshalSASL decodes creds into e per RFC 4422, appendix A. It returns
// [ErrUnexpectedMechanism] if creds does not use [MechanismExternal]. Absent
// (nil) and empty ([]byte{}) credentials both decode to the zero
// [ldap.AuthzID]. Explicit anonymous authorization identities (such as "dn:")
// are rejected.
func (e *External) UnmarshalSASL(creds *ldap.SASLCredentials) error {
	if creds == nil {
		return errors.New("ldap/sasl: nil SASL credentials")
	}
	if creds.Mechanism != MechanismExternal {
		return fmt.Errorf("%w: got %q, want %q", ErrUnexpectedMechanism, creds.Mechanism, MechanismExternal)
	}
	if len(creds.Credentials) == 0 {
		*e = External{}
		return nil
	}
	id, err := ldap.ParseAuthzID(string(creds.Credentials))
	if err != nil {
		return fmt.Errorf("ldap/sasl: invalid EXTERNAL authzId: %w", err)
	}
	if id.IsAnonymous() {
		return errors.New("ldap/sasl: explicit anonymous authzId not allowed in EXTERNAL")
	}
	*e = External{AuthzID: id}
	return nil
}
