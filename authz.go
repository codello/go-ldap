package ldap

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Standard authorization identity prefixes defined by RFC 4513, section 5.2.1.8
// and registered per RFC 4520, section 3.12 (without the trailing colon).
const (
	AuthzPrefixDN   = "dn"
	AuthzPrefixUser = "u"
)

// AuthzID is an LDAP authorization identity as defined by RFC 4513,
// section 5.2.1.8. The zero value represents the anonymous identity
// (RFC 4532, section 2.2).
//
// AuthzID is a comparable value type.
type AuthzID struct {
	// "prefix:value" format, with the prefix normalized to lowercase ASCII
	raw string
}

// DNAuthzID returns an [AuthzID] for dn. An empty dn returns the anonymous
// identity.
func DNAuthzID(dn DN) AuthzID {
	if len(dn) == 0 {
		return AuthzID{}
	}
	return AuthzID{raw: AuthzPrefixDN + ":" + dn.String()}
}

// UserAuthzID returns an [AuthzID] for username.
func UserAuthzID(username string) AuthzID {
	return AuthzID{raw: AuthzPrefixUser + ":" + username}
}

// ParseAuthzID parses an authorization identity in wire string form. The prefix
// is validated against RFC 4520, section 3.12. The value must be valid UTF-8,
// and values with the [AuthzPrefixDN] prefix must be valid RFC 4514 DNs.
//
// An empty string or "dn:" returns the anonymous identity.
func ParseAuthzID(s string) (AuthzID, error) {
	if s == "" {
		return AuthzID{}, nil
	}
	p, val, ok := strings.Cut(s, ":")
	if !ok {
		return AuthzID{}, errors.New("ldap: invalid authzId: missing prefix")
	}
	valid, lower := isKeystring(p)
	if !valid {
		return AuthzID{}, fmt.Errorf("ldap: invalid authzId prefix %q", p)
	}
	if !utf8.ValidString(val) {
		return AuthzID{}, errors.New("ldap: invalid authzId: value is not valid UTF-8")
	}
	if strings.EqualFold(p, AuthzPrefixDN) {
		if val == "" {
			return AuthzID{}, nil
		}
		if !ValidDN(val) {
			return AuthzID{}, errors.New("ldap: invalid authzId: invalid DN syntax")
		}
	}
	if lower {
		return AuthzID{raw: s}, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(p) {
		c := p[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	b.WriteByte(':')
	b.WriteString(val)
	return AuthzID{raw: b.String()}, nil
}

// String returns the wire string form of a, or "" for the anonymous identity.
func (a AuthzID) String() string {
	return a.raw
}

// IsAnonymous reports whether a is the anonymous identity.
func (a AuthzID) IsAnonymous() bool {
	return a.raw == ""
}

// Split returns the lowercase prefix (without the colon) and value of a.
// Both results are empty for the anonymous identity.
func (a AuthzID) Split() (prefix, value string) {
	prefix, value, _ = strings.Cut(a.raw, ":")
	return prefix, value
}

// DN returns the Distinguished Name in a if a has the [AuthzPrefixDN] prefix.
func (a AuthzID) DN() (DN, bool) {
	if val, ok := strings.CutPrefix(a.raw, AuthzPrefixDN+":"); ok {
		dn, err := ParseDN(val)
		if err != nil {
			return nil, false
		}
		return dn, true
	}
	return nil, false
}

// Username returns the user identifier in a if a has the [AuthzPrefixUser]
// prefix.
func (a AuthzID) Username() (string, bool) {
	if val, ok := strings.CutPrefix(a.raw, AuthzPrefixUser+":"); ok {
		return val, true
	}
	return "", false
}

// AppendText implements [encoding.TextAppender].
func (a AuthzID) AppendText(b []byte) ([]byte, error) {
	return append(b, a.raw...), nil
}

// MarshalText implements [encoding.TextMarshaler].
func (a AuthzID) MarshalText() ([]byte, error) {
	return []byte(a.raw), nil
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (a *AuthzID) UnmarshalText(text []byte) error {
	id, err := ParseAuthzID(string(text))
	if err != nil {
		return err
	}
	*a = id
	return nil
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
