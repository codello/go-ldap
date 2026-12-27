package filter_test

import (
	"bytes"
	"reflect"
	"slices"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"(cn=Babs Jensen)",
		"(!(cn=Tim Howes))",
		"(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
		"(o=univ*of*mich*)",
		"(seeAlso=)",
		"(cn:caseExactMatch:=Fred Flintstone)",
		"(cn:=Betty Rubble)",
		"(sn:dn:2.4.6.8.10:=Barney Rubble)",
		"(o:dn:=Ace Industry)",
		"(:1.2.3:=Wilma Flintstone)",
		"(:DN:2.4.6.8.10:=Dino)",
		`(o=Parens R Us \28for all your parenthetical needs\29)`,
		`(cn=*\2A*)`,
		`(bin=\00\00\00\04)`,
		"(bin=a\xff\x80b)",
		"(cn;lang-en=*)",
		"(cn=**)",
		"(&(cn:foo=bar)(sn:=x))",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := filter.Parse(s)
		if err != nil {
			return
		}
		reparsed, err := filter.Parse(got.String())
		if err != nil {
			t.Fatalf("Parse(%q) -> String()=%q failed re-parse: %v", s, got.String(), err)
		}
		if !reflect.DeepEqual(reparsed, got) {
			t.Fatalf("round-trip mismatch for %q: got %#v, want %#v", s, reparsed, got)
		}
	})
}

func hasUnknown(f filter.Filter) bool {
	if f == nil {
		return true
	}
	switch f := f.(type) {
	case *filter.And:
		return slices.ContainsFunc(*f, hasUnknown)
	case *filter.Or:
		return slices.ContainsFunc(*f, hasUnknown)
	case *filter.Not:
		return hasUnknown(f.Filter)
	case *filter.Substrings:
		return f.Initial == nil && len(f.Any) == 0 && f.Final == nil
	}
	return false
}

func FuzzUnmarshal(f *testing.F) {
	for _, tc := range filterWireTests {
		f.Add(tc.wire)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var f1 filter.Filter
		if err := ber.Unmarshal(data, &f1, ldap.EncodingOptions); err != nil {
			return
		}
		if hasUnknown(f1) {
			return
		}
		b1, err := ber.Marshal(&f1, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(%#v) error = %v (decoded from % X)", f1, err, data)
		}
		var f2 filter.Filter
		if err := ber.Unmarshal(b1, &f2, ldap.EncodingOptions); err != nil {
			t.Fatalf("Unmarshal(% X) error = %v (decoded from % X)", b1, err, data)
		}
		b2, err := ber.Marshal(&f2, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(%#v) error = %v", f2, err)
		}
		if !bytes.Equal(b1, b2) {
			t.Fatalf("Marshal(Unmarshal(% X)) = % X (decoded from % X)", b1, b2, data)
		}
	})
}
