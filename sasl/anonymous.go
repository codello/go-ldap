package sasl

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"codello.dev/ldap"
)

// Anonymous holds the optional trace string for the SASL ANONYMOUS mechanism
// (RFC 4505).
type Anonymous struct {
	Trace string
}

// MarshalSASL encodes a as [*ldap.SASLCredentials] per RFC 4505. The
// RFC 3454 section 6 bidirectional check is not applied. An empty Trace
// produces an empty non-nil slice ([]byte{}).
func (a Anonymous) MarshalSASL() (*ldap.SASLCredentials, error) {
	if err := validateTrace(a.Trace); err != nil {
		return nil, err
	}
	raw := []byte{}
	if a.Trace != "" {
		raw = []byte(a.Trace)
	}
	return &ldap.SASLCredentials{
		Mechanism:   MechanismAnonymous,
		Credentials: raw,
	}, nil
}

// UnmarshalSASL decodes creds into a per RFC 4505. It returns
// [ErrUnexpectedMechanism] if creds does not use [MechanismAnonymous]. Absent
// (nil) and empty ([]byte{}) credentials both decode to an empty Trace.
func (a *Anonymous) UnmarshalSASL(creds *ldap.SASLCredentials) error {
	if creds == nil {
		return errors.New("ldap/sasl: nil SASL credentials")
	}
	if creds.Mechanism != MechanismAnonymous {
		return fmt.Errorf("%w: got %q, want %q", ErrUnexpectedMechanism, creds.Mechanism, MechanismAnonymous)
	}
	if len(creds.Credentials) == 0 {
		*a = Anonymous{}
		return nil
	}
	trace := string(creds.Credentials)
	if err := validateTrace(trace); err != nil {
		return err
	}
	*a = Anonymous{Trace: trace}
	return nil
}

// validateTrace checks s against the RFC 4505 trace syntax and prohibition
// rules.
func validateTrace(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("ldap/sasl: invalid UTF-8 in ANONYMOUS trace")
	}
	isToken := strings.IndexByte(s, '@') < 0
	count := 0
	for _, r := range s {
		if isTraceProhibited(r) {
			return fmt.Errorf("ldap/sasl: prohibited character U+%04X in ANONYMOUS trace", r)
		}
		count++
		if isToken && count > 255 {
			return errors.New("ldap/sasl: ANONYMOUS token exceeds 255 characters")
		}
	}
	return nil
}

// isTraceProhibited reports whether r is prohibited by the RFC 4505 section 3
// trace profile.
func isTraceProhibited(r rune) bool {
	if r&0xFFFE == 0xFFFE {
		return true // C.4 non-character code points on all planes
	}
	return unicode.Is(traceProhibited, r)
}

// traceProhibited covers the prohibited character tables of the RFC 4505
// section 3 trace profile (RFC 3454 C.2.1, C.2.2, C.3, C.4, C.5, C.6, C.8,
// C.9), excluding plane 1-14 non-characters handled directly in
// isTraceProhibited.
var traceProhibited = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0000, Hi: 0x001F, Stride: 1}, // C.2.1
		{Lo: 0x007F, Hi: 0x009F, Stride: 1}, // C.2.1 (0x7F) + C.2.2 (0x80-0x9F)
		{Lo: 0x0340, Hi: 0x0341, Stride: 1}, // C.8
		{Lo: 0x06DD, Hi: 0x06DD, Stride: 1}, // C.2.2
		{Lo: 0x070F, Hi: 0x070F, Stride: 1}, // C.2.2
		{Lo: 0x180E, Hi: 0x180E, Stride: 1}, // C.2.2
		{Lo: 0x200C, Hi: 0x200F, Stride: 1}, // C.2.2 + C.8
		{Lo: 0x2028, Hi: 0x202E, Stride: 1}, // C.2.2 + C.8
		{Lo: 0x2060, Hi: 0x2063, Stride: 1}, // C.2.2
		{Lo: 0x206A, Hi: 0x206F, Stride: 1}, // C.2.2 + C.8
		{Lo: 0xD800, Hi: 0xF8FF, Stride: 1}, // C.5 + C.3
		{Lo: 0xFDD0, Hi: 0xFDEF, Stride: 1}, // C.4
		{Lo: 0xFEFF, Hi: 0xFEFF, Stride: 1}, // C.2.2
		{Lo: 0xFFF9, Hi: 0xFFFF, Stride: 1}, // C.2.2 + C.6 + C.4
	},
	R32: []unicode.Range32{
		{Lo: 0x1D173, Hi: 0x1D17A, Stride: 1},  // C.2.2
		{Lo: 0xE0001, Hi: 0xE0001, Stride: 1},  // C.9
		{Lo: 0xE0020, Hi: 0xE007F, Stride: 1},  // C.9
		{Lo: 0xF0000, Hi: 0x10FFFF, Stride: 1}, // C.3 + C.4
	},
	LatinOffset: 2,
}
