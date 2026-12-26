package filter_test

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	ldapfilter "codello.dev/ldap/filter"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "\n", ""))
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func TestFilter_WireRoundTrip(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		filter ldapfilter.Filter
		wire   string
	}{
		"Present": {
			filter: &ldapfilter.Present{Attribute: "objectClass"},
			wire:   "87 0b 6f626a656374436c617373",
		},
		"Equal": {
			filter: &ldapfilter.Equal{Attribute: "cn", Value: []byte("a")},
			wire:   "a3 07 04 02 636e 04 01 61",
		},
		"GreaterOrEqual": {
			filter: &ldapfilter.GreaterOrEqual{Attribute: "n", Value: []byte("1")},
			wire:   "a5 06 04 01 6e 04 01 31",
		},
		"LessOrEqual": {
			filter: &ldapfilter.LessOrEqual{Attribute: "n", Value: []byte("9")},
			wire:   "a6 06 04 01 6e 04 01 39",
		},
		"ApproxMatch": {
			filter: &ldapfilter.ApproxMatch{Attribute: "cn", Value: []byte("al")},
			wire:   "a8 08 04 02 636e 04 02 616c",
		},
		"Substrings": {
			filter: &ldapfilter.Substrings{
				Attribute: "cn",
				Initial:   []byte("a"),
				Any:       [][]byte{[]byte("b"), []byte("c")},
				Final:     []byte("d"),
			},
			wire: "a4 12 04 02 636e 30 0c 80 01 61 81 01 62 81 01 63 82 01 64",
		},
		"SubstringsEmptyInitialAndFinal": {
			filter: &ldapfilter.Substrings{
				Attribute: "cn",
				Initial:   []byte{},
				Final:     []byte{},
			},
			wire: "a4 0a 04 02 636e 30 04 80 00 82 00",
		},
		"ExtensibleMatchAttributeOnly": {
			filter: &ldapfilter.ExtensibleMatch{Attribute: "cn", Value: []byte("x")},
			wire:   "a9 07 82 02 636e 83 01 78",
		},
		"ExtensibleMatchRuleOnly": {
			filter: &ldapfilter.ExtensibleMatch{MatchingRule: "2.5.13.5", Value: []byte("x")},
			wire:   "a9 0d 81 08 322e352e31332e35 83 01 78",
		},
		"ExtensibleMatchFull": {
			filter: &ldapfilter.ExtensibleMatch{
				MatchingRule: "2.5.13.2",
				Attribute:    "cn",
				Value:        []byte("a"),
				DNAttributes: true,
			},
			wire: "a9 14 81 08 322e352e31332e32 82 02 636e 83 01 61 84 01 ff",
		},
		"NestedAndOrNot": {
			filter: &ldapfilter.And{
				&ldapfilter.Or{
					&ldapfilter.Present{Attribute: "a"},
					&ldapfilter.Present{Attribute: "b"},
				},
				&ldapfilter.Not{&ldapfilter.Present{Attribute: "c"}},
			},
			wire: "a0 0d a1 06 87 01 61 87 01 62 a2 03 87 01 63",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := mustHex(t, tc.wire)

			got, err := ber.Marshal(&tc.filter, ldap.EncodingOptions)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Marshal() =\n  % x\nwant:\n  % x", got, want)
			}

			var decoded ldapfilter.Filter
			if err := ber.Unmarshal(want, &decoded, ldap.EncodingOptions); err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(decoded, tc.filter) {
				t.Errorf("Unmarshal() = %#v, want %#v", decoded, tc.filter)
			}
		})
	}
}

func TestFilter_EncodeRejected(t *testing.T) {
	t.Parallel()

	cases := map[string]ldapfilter.Filter{
		"EmptyAnd":                  &ldapfilter.And{},
		"EmptyOr":                   &ldapfilter.Or{},
		"EmptySubstrings":           &ldapfilter.Substrings{Attribute: "cn"},
		"ExtensibleMatchNoRuleAttr": &ldapfilter.ExtensibleMatch{Value: []byte("x")},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ber.Marshal(&f, ldap.EncodingOptions); err == nil {
				t.Error("Marshal() = nil, want constraint error")
			}
		})
	}
}

func TestFilter_InvalidDecode(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"InitialNotFirst":           "a4 0c 04 02 636e 30 06 81 01 61 80 01 62",
		"DuplicateInitial":          "a4 0c 04 02 636e 30 06 80 01 61 80 01 62",
		"AnyAfterFinal":             "a4 0c 04 02 636e 30 06 82 01 61 81 01 62",
		"DuplicateFinal":            "a4 0c 04 02 636e 30 06 82 01 61 82 01 62",
		"ExtensibleMatchNoRuleAttr": "a9 03 83 01 78",
	}
	for name, hexWire := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var f ldapfilter.Filter
			if err := ber.Unmarshal(mustHex(t, hexWire), &f, ldap.EncodingOptions); err == nil {
				t.Errorf("Unmarshal() = %#v, want error", f)
			}
		})
	}
}

func TestFilter_UnknownNestedAlternative(t *testing.T) {
	t.Parallel()

	// Not wrapping unknown filter tag [10] (0x8a).
	var f ldapfilter.Filter
	if err := ber.Unmarshal(mustHex(t, "a2 03 8a 01 00"), &f, ldap.EncodingOptions); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	not, ok := f.(*ldapfilter.Not)
	if !ok || not.Filter != nil {
		t.Errorf("Unmarshal() = %#v, want &Not{Filter: nil}", f)
	}
}
