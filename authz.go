package ldap

import (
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
// section 5.2.1.8, or empty for an anonymous identity (RFC 4532, section 2.2).
type AuthzID string

// DNAuthzID returns an [AuthzID] for dn.
func DNAuthzID(dn DN) AuthzID {
	return AuthzID(AuthzPrefixDN + ":" + string(dn))
}

// UserAuthzID returns an [AuthzID] for username.
func UserAuthzID(username string) AuthzID {
	return AuthzID(AuthzPrefixUser + ":" + username)
}

// IsAnonymous reports whether a is the empty anonymous identity.
func (a AuthzID) IsAnonymous() bool {
	return a == ""
}

// IsValid reports whether a is empty (anonymous) or has a valid RFC 4520
// section 3.12 prefix and UTF-8 value.
func (a AuthzID) IsValid() bool {
	if a == "" {
		return true
	}
	p, val, ok := strings.Cut(string(a), ":")
	if !ok || p == "" || !utf8.ValidString(val) {
		return false
	}
	for i := range len(p) {
		c := p[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 && !letter {
			return false
		}
		if !letter && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	// TODO: Validate DN syntax for AuthzPrefixDN once DN.IsValid is implemented.
	return true
}

// Split separates a at its first colon into the prefix (without the colon,
// normalized to lowercase) and the remaining value. If a contains no colon,
// both results are empty.
func (a AuthzID) Split() (prefix, value string) {
	p, val, ok := strings.Cut(string(a), ":")
	if !ok {
		return "", ""
	}
	return strings.ToLower(p), val
}

// DN returns the Distinguished Name in a if a has the [AuthzPrefixDN] prefix
// (matched case-insensitively).
func (a AuthzID) DN() (DN, bool) {
	if prefix, val := a.Split(); prefix == AuthzPrefixDN {
		return DN(val), true
	}
	return "", false
}

// Username returns the user identifier in a if a has the [AuthzPrefixUser]
// prefix (matched case-insensitively).
func (a AuthzID) Username() (string, bool) {
	if prefix, val := a.Split(); prefix == AuthzPrefixUser {
		return val, true
	}
	return "", false
}
