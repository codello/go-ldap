package filter_test

import (
	"reflect"
	"strings"
	"testing"

	"codello.dev/ldap/filter"
)

func TestParse(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		in      string
		want    filter.Filter
		wantStr string
	}{
		// RFC 4515, section 4 examples.
		"RFC4515_Equal": {
			in:      "(cn=Babs Jensen)",
			want:    &filter.Equal{Attribute: "cn", Value: []byte("Babs Jensen")},
			wantStr: "(cn=Babs Jensen)",
		},
		"RFC4515_Not": {
			in:      "(!(cn=Tim Howes))",
			want:    &filter.Not{Filter: &filter.Equal{Attribute: "cn", Value: []byte("Tim Howes")}},
			wantStr: "(!(cn=Tim Howes))",
		},
		"RFC4515_AndOrSubstrings": {
			in: "(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
			want: &filter.And{
				&filter.Equal{Attribute: "objectClass", Value: []byte("Person")},
				&filter.Or{
					&filter.Equal{Attribute: "sn", Value: []byte("Jensen")},
					&filter.Substrings{Attribute: "cn", Initial: []byte("Babs J")},
				},
			},
			wantStr: "(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
		},
		"RFC4515_SubstringsAny": {
			in: "(o=univ*of*mich*)",
			want: &filter.Substrings{
				Attribute: "o",
				Initial:   []byte("univ"),
				Any:       [][]byte{[]byte("of"), []byte("mich")},
			},
			wantStr: "(o=univ*of*mich*)",
		},
		"RFC4515_EmptyEqual": {
			in:      "(seeAlso=)",
			want:    &filter.Equal{Attribute: "seeAlso", Value: []byte{}},
			wantStr: "(seeAlso=)",
		},
		"RFC4515_ExtensibleAttrAndRule": {
			in: "(cn:caseExactMatch:=Fred Flintstone)",
			want: &filter.ExtensibleMatch{
				Attribute:    "cn",
				MatchingRule: "caseExactMatch",
				Value:        []byte("Fred Flintstone"),
			},
			wantStr: "(cn:caseExactMatch:=Fred Flintstone)",
		},
		"RFC4515_ExtensibleAttrOnly": {
			in: "(cn:=Betty Rubble)",
			want: &filter.ExtensibleMatch{
				Attribute: "cn",
				Value:     []byte("Betty Rubble"),
			},
			wantStr: "(cn:=Betty Rubble)",
		},
		"RFC4515_ExtensibleFull": {
			in: "(sn:dn:2.4.6.8.10:=Barney Rubble)",
			want: &filter.ExtensibleMatch{
				Attribute:    "sn",
				MatchingRule: "2.4.6.8.10",
				DNAttributes: true,
				Value:        []byte("Barney Rubble"),
			},
			wantStr: "(sn:dn:2.4.6.8.10:=Barney Rubble)",
		},
		"RFC4515_ExtensibleAttrDN": {
			in: "(o:dn:=Ace Industry)",
			want: &filter.ExtensibleMatch{
				Attribute:    "o",
				DNAttributes: true,
				Value:        []byte("Ace Industry"),
			},
			wantStr: "(o:dn:=Ace Industry)",
		},
		"RFC4515_ExtensibleRuleOnly": {
			in: "(:1.2.3:=Wilma Flintstone)",
			want: &filter.ExtensibleMatch{
				MatchingRule: "1.2.3",
				Value:        []byte("Wilma Flintstone"),
			},
			wantStr: "(:1.2.3:=Wilma Flintstone)",
		},
		"RFC4515_ExtensibleUpperDN": {
			in: "(:DN:2.4.6.8.10:=Dino)",
			want: &filter.ExtensibleMatch{
				MatchingRule: "2.4.6.8.10",
				DNAttributes: true,
				Value:        []byte("Dino"),
			},
			wantStr: "(:dn:2.4.6.8.10:=Dino)",
		},
		"ExtensibleAttrNamedDN": {
			in: "(dn:=value)",
			want: &filter.ExtensibleMatch{
				Attribute: "dn",
				Value:     []byte("value"),
			},
			wantStr: "(dn:=value)",
		},
		"RFC4515_EscapeParens": {
			in:      `(o=Parens R Us \28for all your parenthetical needs\29)`,
			want:    &filter.Equal{Attribute: "o", Value: []byte("Parens R Us (for all your parenthetical needs)")},
			wantStr: `(o=Parens R Us \28for all your parenthetical needs\29)`,
		},
		"RFC4515_EscapeStar": {
			in:      `(cn=*\2A*)`,
			want:    &filter.Substrings{Attribute: "cn", Any: [][]byte{[]byte("*")}},
			wantStr: `(cn=*\2A*)`,
		},
		"RFC4515_EscapeBackslash": {
			in:      `(filename=C:\5cMyFile)`,
			want:    &filter.Equal{Attribute: "filename", Value: []byte(`C:\MyFile`)},
			wantStr: `(filename=C:\5CMyFile)`,
		},
		"RFC4515_EscapeBinaryNUL": {
			in:      `(bin=\00\00\00\04)`,
			want:    &filter.Equal{Attribute: "bin", Value: []byte{0x00, 0x00, 0x00, 0x04}},
			wantStr: "(bin=\\00\\00\\00\x04)",
		},
		"RFC4515_EscapeUTF8": {
			in:      `(sn=Lu\c4\8di\c4\87)`,
			want:    &filter.Equal{Attribute: "sn", Value: []byte("Lučić")},
			wantStr: "(sn=Lučić)",
		},
		"RFC4515_OIDAttr": {
			in:      `(1.3.6.1.4.1.1466.0=\04\02\48\69)`,
			want:    &filter.Equal{Attribute: "1.3.6.1.4.1.1466.0", Value: []byte{0x04, 0x02, 'H', 'i'}},
			wantStr: "(1.3.6.1.4.1.1466.0=\x04\x02Hi)",
		},

		// Additional operators and edge cases.
		"Present": {
			in:      "(objectClass=*)",
			want:    &filter.Present{Attribute: "objectClass"},
			wantStr: "(objectClass=*)",
		},
		"GreaterOrEqual": {
			in:      "(age>=21)",
			want:    &filter.GreaterOrEqual{Attribute: "age", Value: []byte("21")},
			wantStr: "(age>=21)",
		},
		"LessOrEqual": {
			in:      "(age<=65)",
			want:    &filter.LessOrEqual{Attribute: "age", Value: []byte("65")},
			wantStr: "(age<=65)",
		},
		"ApproxMatch": {
			in:      "(cn~=Alice)",
			want:    &filter.ApproxMatch{Attribute: "cn", Value: []byte("Alice")},
			wantStr: "(cn~=Alice)",
		},
		"AttrOptions": {
			in:      "(cn;lang-en;binary=Alice)",
			want:    &filter.Equal{Attribute: "cn;lang-en;binary", Value: []byte("Alice")},
			wantStr: "(cn;lang-en;binary=Alice)",
		},
		"OIDAttrWithOption": {
			in:      "(2.5.4.3;lang-de=*)",
			want:    &filter.Present{Attribute: "2.5.4.3;lang-de"},
			wantStr: "(2.5.4.3;lang-de=*)",
		},
		"SubstringsFinalOnly": {
			in:      "(cn=*Smith)",
			want:    &filter.Substrings{Attribute: "cn", Final: []byte("Smith")},
			wantStr: "(cn=*Smith)",
		},
		"SubstringsInitialAndFinal": {
			in:      "(cn=Alice*Smith)",
			want:    &filter.Substrings{Attribute: "cn", Initial: []byte("Alice"), Final: []byte("Smith")},
			wantStr: "(cn=Alice*Smith)",
		},
		"SubstringsAllParts": {
			in: "(cn=a*b*c*d)",
			want: &filter.Substrings{
				Attribute: "cn",
				Initial:   []byte("a"),
				Any:       [][]byte{[]byte("b"), []byte("c")},
				Final:     []byte("d"),
			},
			wantStr: "(cn=a*b*c*d)",
		},
		"SubstringsDoubleStar": {
			in:      "(cn=**)",
			want:    &filter.Substrings{Attribute: "cn", Any: [][]byte{{}}},
			wantStr: "(cn=**)",
		},
		"NonUTF8RawInputEscapedOnString": {
			in:      "(bin=a\xff\x80b)",
			want:    &filter.Equal{Attribute: "bin", Value: []byte{'a', 0xff, 0x80, 'b'}},
			wantStr: `(bin=a\FF\80b)`,
		},
		"DirectUTF8": {
			in:      "(cn=Ümlaut)",
			want:    &filter.Equal{Attribute: "cn", Value: []byte("Ümlaut")},
			wantStr: "(cn=Ümlaut)",
		},
		"LiteralReplacementChar": {
			in:      "(cn=a\uFFFDb)",
			want:    &filter.Equal{Attribute: "cn", Value: []byte("a\uFFFDb")},
			wantStr: "(cn=a\uFFFDb)",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := filter.Parse(tc.in)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Parse(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
			if s := got.String(); s != tc.wantStr {
				t.Errorf("String() = %q, want %q", s, tc.wantStr)
			}
			reparsed, err := filter.Parse(got.String())
			if err != nil {
				t.Fatalf("Parse(got.String()=%q) error: %v", got.String(), err)
			}
			if !reflect.DeepEqual(reparsed, got) {
				t.Errorf("round-trip = %#v, want %#v", reparsed, got)
			}
		})
	}
}

func TestParse_Invalid(t *testing.T) {
	t.Parallel()

	invalid := map[string]string{
		"Empty":                   "",
		"MissingParens":           "cn=alice",
		"UnclosedParen":           "(cn=alice",
		"EmptyParens":             "()",
		"TrailingChars":           "(cn=alice)(sn=smith)",
		"TrailingSpace":           "(cn=alice) ",
		"EmptyAnd":                "(&)",
		"EmptyOr":                 "(|)",
		"EmptyNot":                "(!)",
		"NotMultipleChildren":     "(!(cn=a)(cn=b))",
		"AndGarbage":              "(&(cn=a)x)",
		"InvalidAttrStartsDigit":  "(1cn=a)",
		"InvalidAttrSpace":        "(cn =a)",
		"InvalidAttrTrailingSemi": "(cn;=a)",
		"InvalidAttrEmptyOption":  "(cn;;lang=a)",
		"InvalidAttrBadOption":    "(cn;lang_en=a)",
		"InvalidOIDSingleArc":     "(1=a)",
		"InvalidOIDLeadingZero":   "(01.2=a)",
		"MissingOperator":         "(cn)",
		"BrokenTilde":             "(cn~a)",
		"BrokenGT":                "(cn>a)",
		"BrokenLT":                "(cn<a)",
		"UnescapedStarInGE":       "(cn>=a*b)",
		"UnescapedStarInLE":       "(cn<=a*b)",
		"UnescapedStarInApprox":   "(cn~=a*b)",
		"UnescapedStarInExt":      "(cn:=a*b)",
		"UnescapedLParen":         "(cn=a(b)",
		"UnescapedNUL":            "(cn=a\x00b)",
		"NonHexEscapeStar":        `(cn=\*)`,
		"NonHexEscapeBackslash":   `(cn=\\)`,
		"IncompleteEscape":        `(cn=a\2)`,
		"TrailingBackslash":       `(cn=a\)`,
		"InvalidHexEscape":        `(cn=a\2g)`,
		"ExtEmpty":                "(:=val)",
		"ExtDNOnly":               "(:dn:=val)",
		"ExtMissingEquals":        "(cn:caseExactMatch:val)",
		"ExtMissingColon":         "(cn:caseExactMatch=val)",
		"ExtInvalidRule":          "(cn:1bad:=val)",
		"ExtReversedDN":           "(cn:1.2.3:dn:=val)",
		"ExtExtraSegment":         "(cn:dn:1.2.3:extra:=val)",
		"ExtEmptyRule":            "(cn::=val)",
		"NestedTooDeep":           strings.Repeat("(!", 65) + "(cn=a)" + strings.Repeat(")", 65),
	}

	for name, in := range invalid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := filter.Parse(in); err == nil {
				t.Errorf("Parse(%q) = %#v, want error", in, got)
			}
		})
	}
}

func TestString_NilAndEmpty(t *testing.T) {
	t.Parallel()

	// Nil receivers and malformed structs must not panic.
	cases := map[string]struct {
		f    filter.Filter
		want string
	}{
		"NilAnd":         {(*filter.And)(nil), ""},
		"NilOr":          {(*filter.Or)(nil), ""},
		"NilNot":         {(*filter.Not)(nil), ""},
		"NilEqual":       {(*filter.Equal)(nil), ""},
		"NilSubstrings":  {(*filter.Substrings)(nil), ""},
		"NilGE":          {(*filter.GreaterOrEqual)(nil), ""},
		"NilLE":          {(*filter.LessOrEqual)(nil), ""},
		"NilPresent":     {(*filter.Present)(nil), ""},
		"NilApprox":      {(*filter.ApproxMatch)(nil), ""},
		"NilExtensible":  {(*filter.ExtensibleMatch)(nil), ""},
		"EmptyAnd":       {&filter.And{}, "(&)"},
		"EmptyNot":       {&filter.Not{}, "(!)"},
		"AndWithNilElem": {&filter.And{nil, &filter.Present{Attribute: "cn"}}, "(&(cn=*))"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.f.String(); got != tc.want {
				t.Errorf("String() = %q, want %q", got, tc.want)
			}
			appended, err := tc.f.AppendText([]byte("pre:"))
			if err != nil {
				t.Fatalf("AppendText() error: %v", err)
			}
			if string(appended) != "pre:"+tc.want {
				t.Errorf("AppendText() = %q, want %q", appended, "pre:"+tc.want)
			}
			marshaled, err := tc.f.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText() error: %v", err)
			}
			if string(marshaled) != tc.want {
				t.Errorf("MarshalText() = %q, want %q", marshaled, tc.want)
			}
		})
	}
}

func TestFilter_TextMarshaling(t *testing.T) {
	t.Parallel()

	filters := []filter.Filter{
		&filter.And{&filter.Present{Attribute: "a"}},
		&filter.Or{&filter.Present{Attribute: "a"}},
		&filter.Not{Filter: &filter.Present{Attribute: "a"}},
		&filter.Equal{Attribute: "cn", Value: []byte("a")},
		&filter.Substrings{Attribute: "cn", Initial: []byte("a")},
		&filter.GreaterOrEqual{Attribute: "n", Value: []byte("1")},
		&filter.LessOrEqual{Attribute: "n", Value: []byte("9")},
		&filter.Present{Attribute: "cn"},
		&filter.ApproxMatch{Attribute: "cn", Value: []byte("a")},
		&filter.ExtensibleMatch{Attribute: "cn", Value: []byte("a")},
	}
	for _, f := range filters {
		want := f.String()
		appended, err := f.AppendText([]byte("f:"))
		if err != nil {
			t.Fatalf("%T.AppendText() error: %v", f, err)
		}
		if string(appended) != "f:"+want {
			t.Errorf("%T.AppendText() = %q, want %q", f, appended, "f:"+want)
		}
		marshaled, err := f.MarshalText()
		if err != nil {
			t.Fatalf("%T.MarshalText() error: %v", f, err)
		}
		if string(marshaled) != want {
			t.Errorf("%T.MarshalText() = %q, want %q", f, marshaled, want)
		}
	}
}

func BenchmarkParse(b *testing.B) {
	const s = "(&(objectClass=inetOrgPerson)(|(uid=alice)(mail=alice@example.com)))"
	for b.Loop() {
		if _, err := filter.Parse(s); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFilter_String(b *testing.B) {
	f, err := filter.Parse("(&(objectClass=inetOrgPerson)(|(uid=alice)(mail=alice@example.com)))")
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if f.String() == "" {
			b.Fatal("empty")
		}
	}
}

func FuzzParse(f *testing.F) {
	seeds := []string{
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
	}
	for _, s := range seeds {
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
