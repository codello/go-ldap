// Package filter defines LDAP search filters as specified in RFC 4511,
// section 4.5.1.7.
package filter

import (
	"encoding"
	"fmt"

	"codello.dev/asn1"
)

// Filter is an LDAP search filter (RFC 4511, section 4.5.1.7). All concrete
// implementations are pointer types. Unknown filter types decode as nil.
//
// String, AppendText, and MarshalText format a filter in RFC 4515 string form
// without validating attribute descriptions or matching rule identifiers. The
// output is only a valid RFC 4515 filter when those fields are valid.
type Filter interface {
	fmt.Stringer
	encoding.TextAppender
	encoding.TextMarshaler
	isFilter(_ asn1.ChoiceOf[filterAlts])
}

// And matches when all contained filters match. Must be non-empty.
type And []Filter

// Or matches when at least one contained filter matches. Must be non-empty.
type Or []Filter

// Not negates the result of Filter.
type Not struct {
	Filter Filter
}

// Equal matches when an attribute has a value equal to Value.
type Equal struct {
	Attribute string
	Value     []byte
}

// Substrings matches an attribute against an ordered sequence of substring
// assertions (RFC 4511, section 4.5.1.7.2). At least one of Initial, Any, or
// Final must be present when encoded.
type Substrings struct {
	Attribute string
	Initial   []byte
	Any       [][]byte
	Final     []byte
}

// GreaterOrEqual matches when an attribute has a value greater than or equal to
// Value.
type GreaterOrEqual struct {
	Attribute string
	Value     []byte
}

// LessOrEqual matches when an attribute has a value less than or equal to
// Value.
type LessOrEqual struct {
	Attribute string
	Value     []byte
}

// Present matches when the named attribute is present in an entry.
type Present struct {
	Attribute string
}

// ApproxMatch matches when an attribute has a value approximately equal to
// Value.
type ApproxMatch struct {
	Attribute string
	Value     []byte
}

// ExtensibleMatch matches an entry using a specified matching rule, attribute
// type, or DN attributes (MatchingRuleAssertion in RFC 4511, section 4.5.1.7.7).
// At least one of MatchingRule or Attribute must be set.
type ExtensibleMatch struct {
	MatchingRule string
	Attribute    string
	Value        []byte
	DNAttributes bool
}

func (*And) isFilter(asn1.ChoiceOf[filterAlts])             {}
func (*Or) isFilter(asn1.ChoiceOf[filterAlts])              {}
func (*Not) isFilter(asn1.ChoiceOf[filterAlts])             {}
func (*Equal) isFilter(asn1.ChoiceOf[filterAlts])           {}
func (*Substrings) isFilter(asn1.ChoiceOf[filterAlts])      {}
func (*GreaterOrEqual) isFilter(asn1.ChoiceOf[filterAlts])  {}
func (*LessOrEqual) isFilter(asn1.ChoiceOf[filterAlts])     {}
func (*Present) isFilter(asn1.ChoiceOf[filterAlts])         {}
func (*ApproxMatch) isFilter(asn1.ChoiceOf[filterAlts])     {}
func (*ExtensibleMatch) isFilter(asn1.ChoiceOf[filterAlts]) {}
