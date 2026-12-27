package ldap_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func FuzzParseDN(f *testing.F) {
	for _, s := range []string{
		"",
		"cn=alice",
		"UID=jsmith,DC=example,DC=net",
		"OU=Sales+CN=J. Smith,DC=example,DC=net",
		`CN=James \"Jim\" Smith\, III,DC=example,DC=net`,
		`CN=Before\0dAfter,DC=example,DC=net`,
		"1.3.6.1.4.1.1466.0=#04024869",
		`CN=Lu\C4\8Di\C4\87`,
		`cn=\ \"\#\+\,\;\<\=\>\\\ `,
		`cn=a\00b`,
		`cn=\ff`,
		"cn=,dc=com",
		"cn=a ,dc=com",
		"cn=#,dc=com",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ldap.ParseDN(s)
		if valid := ldap.ValidDN(s); valid != (err == nil) {
			t.Fatalf("ValidDN(%q) = %t, ParseDN err = %v", s, valid, err)
		}
		if err != nil {
			return
		}
		reparsed, err := ldap.ParseDN(got.String())
		if err != nil {
			t.Fatalf("ParseDN(%q) -> String()=%q failed re-parse: %v", s, got.String(), err)
		}
		if !reflect.DeepEqual(reparsed, got) {
			t.Fatalf("round-trip mismatch for %q: got %#v, want %#v", s, reparsed, got)
		}
	})
}

func FuzzParseRDN(f *testing.F) {
	for _, s := range []string{
		"",
		"cn=alice",
		"OU=Sales+CN=J. Smith",
		`CN=James \"Jim\" Smith\, III`,
		"1.3.6.1.4.1.1466.0=#04024869",
		"cn=alice,dc=com",
		"cn=alice+",
		`cn=\z`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ldap.ParseRDN(s)
		if valid := ldap.ValidRDN(s); valid != (err == nil) {
			t.Fatalf("ValidRDN(%q) = %t, ParseRDN err = %v", s, valid, err)
		}
		if err != nil {
			return
		}
		reparsed, err := ldap.ParseRDN(got.String())
		if err != nil {
			t.Fatalf("ParseRDN(%q) -> String()=%q failed re-parse: %v", s, got.String(), err)
		}
		if !reflect.DeepEqual(reparsed, got) {
			t.Fatalf("round-trip mismatch for %q: got %#v, want %#v", s, reparsed, got)
		}
	})
}

func FuzzParseAuthzID(f *testing.F) {
	for _, s := range []string{
		"",
		"dn:",
		"DN:cn=alice,dc=example,dc=com",
		"u:alice",
		"U:",
		"X-Custom1:val:ue",
		"no-colon",
		"dn:not-a-dn",
		"u:\xff",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ldap.ParseAuthzID(s)
		if err != nil {
			return
		}
		reparsed, err := ldap.ParseAuthzID(got.String())
		if err != nil {
			t.Fatalf("ParseAuthzID(%q) -> String()=%q failed re-parse: %v", s, got.String(), err)
		}
		if reparsed != got {
			t.Fatalf("round-trip mismatch for %q: got %q, want %q", s, reparsed, got)
		}
	})
}

// hasUnknownFilter reports whether f contains an unknown extensible choice
// decoded as nil or an empty Substrings.
func hasUnknownFilter(f filter.Filter) bool {
	if f == nil {
		return true
	}
	switch f := f.(type) {
	case *filter.And:
		return slices.ContainsFunc(*f, hasUnknownFilter)
	case *filter.Or:
		return slices.ContainsFunc(*f, hasUnknownFilter)
	case *filter.Not:
		return hasUnknownFilter(f.Filter)
	case *filter.Substrings:
		return f.Initial == nil && len(f.Any) == 0 && f.Final == nil
	}
	return false
}

// hasUnknownChoice reports whether msg contains an unknown ASN.1 CHOICE
// extension decoded as nil that cannot be re-marshaled.
func hasUnknownChoice(msg ldap.Message) bool {
	if msg.Op == nil {
		return true
	}
	switch op := msg.Op.(type) {
	case *ldap.BindRequest:
		return op.Authentication == nil
	case *ldap.SearchRequest:
		return hasUnknownFilter(op.Filter)
	}
	return false
}

func FuzzMessage(f *testing.F) {
	for _, tc := range messageWireTests {
		f.Add(tc.wire)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var m1 ldap.Message
		if err := ber.Unmarshal(data, &m1, ldap.EncodingOptions); err != nil {
			return
		}
		if hasUnknownChoice(m1) {
			return
		}
		b1, err := ber.Marshal(m1, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", m1, err, data)
		}
		var m2 ldap.Message
		if err := ber.Unmarshal(b1, &m2, ldap.EncodingOptions); err != nil {
			t.Fatalf("Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
		}
		b2, err := ber.Marshal(m2, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(%#v) error = %v", m2, err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("Marshal(Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
		}
	})
}
