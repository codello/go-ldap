package sasl

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"codello.dev/ldap"
)

// Plain holds credentials for the SASL PLAIN mechanism (RFC 4616).
//
// A zero AuthzID indicates that no authorization identity is specified and the
// server should derive it from AuthcID (RFC 4616, section 2).
type Plain struct {
	AuthzID  ldap.AuthzID
	AuthcID  string
	Password []byte
}

// MarshalSASL encodes p as [*ldap.SASLCredentials] per RFC 4616.
func (p Plain) MarshalSASL() (*ldap.SASLCredentials, error) {
	authz := p.AuthzID.String()
	if !utf8.ValidString(authz) || strings.IndexByte(authz, 0) >= 0 {
		return nil, errors.New("ldap/sasl: invalid PLAIN authzId")
	}
	if p.AuthcID == "" || !utf8.ValidString(p.AuthcID) || strings.IndexByte(p.AuthcID, 0) >= 0 {
		return nil, errors.New("ldap/sasl: invalid PLAIN authcId")
	}
	if len(p.Password) == 0 || !utf8.Valid(p.Password) || bytes.IndexByte(p.Password, 0) >= 0 {
		return nil, errors.New("ldap/sasl: invalid PLAIN password")
	}

	buf := make([]byte, 0, len(authz)+1+len(p.AuthcID)+1+len(p.Password))
	buf = append(buf, authz...)
	buf = append(buf, 0)
	buf = append(buf, p.AuthcID...)
	buf = append(buf, 0)
	buf = append(buf, p.Password...)
	return &ldap.SASLCredentials{
		Mechanism:   MechanismPlain,
		Credentials: buf,
	}, nil
}

// UnmarshalSASL decodes creds into p per RFC 4616. It returns
// [ErrUnexpectedMechanism] if creds does not use [MechanismPlain]. Explicit
// anonymous authorization identities (such as "dn:") are rejected.
func (p *Plain) UnmarshalSASL(creds *ldap.SASLCredentials) error {
	if creds == nil {
		return errors.New("ldap/sasl: nil SASL credentials")
	}
	if creds.Mechanism != MechanismPlain {
		return fmt.Errorf("%w: got %q, want %q", ErrUnexpectedMechanism, creds.Mechanism, MechanismPlain)
	}
	if creds.Credentials == nil {
		return errors.New("ldap/sasl: missing PLAIN credentials")
	}

	authzRaw, rest, ok := bytes.Cut(creds.Credentials, []byte{0})
	if !ok {
		return errors.New("ldap/sasl: malformed PLAIN credentials")
	}
	authcRaw, passRaw, ok := bytes.Cut(rest, []byte{0})
	if !ok || bytes.IndexByte(passRaw, 0) >= 0 {
		return errors.New("ldap/sasl: malformed PLAIN credentials")
	}
	if len(authcRaw) == 0 || !utf8.Valid(authcRaw) {
		return errors.New("ldap/sasl: invalid PLAIN authcId")
	}
	if len(passRaw) == 0 || !utf8.Valid(passRaw) {
		return errors.New("ldap/sasl: invalid PLAIN password")
	}

	var authzID ldap.AuthzID
	if len(authzRaw) > 0 {
		id, err := ldap.ParseAuthzID(string(authzRaw))
		if err != nil {
			return fmt.Errorf("ldap/sasl: invalid PLAIN authzId: %w", err)
		}
		if id.IsAnonymous() {
			return errors.New("ldap/sasl: explicit anonymous authzId not allowed in PLAIN")
		}
		authzID = id
	}

	*p = Plain{
		AuthzID:  authzID,
		AuthcID:  string(authcRaw),
		Password: bytes.Clone(passRaw),
	}
	return nil
}
