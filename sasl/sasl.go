// Package sasl provides codec types for common LDAP SASL mechanisms.
package sasl

import "errors"

// ErrUnexpectedMechanism is returned by UnmarshalSASL methods when the
// [*ldap.SASLCredentials] carries a different mechanism name than expected.
var ErrUnexpectedMechanism = errors.New("ldap/sasl: unexpected SASL mechanism")

// Standard SASL mechanism names.
const (
	MechanismExternal  = "EXTERNAL"
	MechanismPlain     = "PLAIN"
	MechanismAnonymous = "ANONYMOUS"
)
