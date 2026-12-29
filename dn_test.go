package ldap_test

import (
	"reflect"
	"strings"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

func TestParseDN(t *testing.T) {
	t.Parallel()

	valid := map[string]struct {
		in      string
		want    ldap.DN
		wantStr string
	}{
		"Empty": {
			in:      "",
			want:    nil,
			wantStr: "",
		},
		"SingleRDN": {
			in:      "cn=alice",
			want:    ldap.DN{{{Type: "cn", Value: "alice"}}},
			wantStr: "cn=alice",
		},
		"RFC4514_Simple": {
			in: "UID=jsmith,DC=example,DC=net",
			want: ldap.DN{
				{{Type: "UID", Value: "jsmith"}},
				{{Type: "DC", Value: "example"}},
				{{Type: "DC", Value: "net"}},
			},
			wantStr: "UID=jsmith,DC=example,DC=net",
		},
		"RFC4514_MultiValuedRDN": {
			in: "OU=Sales+CN=J. Smith,DC=example,DC=net",
			want: ldap.DN{
				{{Type: "OU", Value: "Sales"}, {Type: "CN", Value: "J. Smith"}},
				{{Type: "DC", Value: "example"}},
				{{Type: "DC", Value: "net"}},
			},
			wantStr: "OU=Sales+CN=J. Smith,DC=example,DC=net",
		},
		"RFC4514_EscapedSpecials": {
			in: `CN=James \"Jim\" Smith\, III,DC=example,DC=net`,
			want: ldap.DN{
				{{Type: "CN", Value: `James "Jim" Smith, III`}},
				{{Type: "DC", Value: "example"}},
				{{Type: "DC", Value: "net"}},
			},
			wantStr: `CN=James \"Jim\" Smith\, III,DC=example,DC=net`,
		},
		"RFC4514_HexEscapeCR": {
			in: `CN=Before\0dAfter,DC=example,DC=net`,
			want: ldap.DN{
				{{Type: "CN", Value: "Before\rAfter"}},
				{{Type: "DC", Value: "example"}},
				{{Type: "DC", Value: "net"}},
			},
			wantStr: "CN=Before\rAfter,DC=example,DC=net",
		},
		"RFC4514_OIDHexBER": {
			in: "1.3.6.1.4.1.1466.0=#04024869",
			want: ldap.DN{
				{{Type: "1.3.6.1.4.1.1466.0", BER: ber.RawValue{0x04, 0x02, 'H', 'i'}}},
			},
			wantStr: "1.3.6.1.4.1.1466.0=#04024869",
		},
		"RFC4514_HexEscapedUTF8": {
			in:      `CN=Lu\C4\8Di\C4\87`,
			want:    ldap.DN{{{Type: "CN", Value: "Lučić"}}},
			wantStr: "CN=Lučić",
		},
		"DirectUTF8": {
			in: "CN=Lučić,O=Ümlaut",
			want: ldap.DN{
				{{Type: "CN", Value: "Lučić"}},
				{{Type: "O", Value: "Ümlaut"}},
			},
			wantStr: "CN=Lučić,O=Ümlaut",
		},
		"EmptyValue": {
			in: "cn=,ou=+uid=,dc=com",
			want: ldap.DN{
				{{Type: "cn", Value: ""}},
				{{Type: "ou", Value: ""}, {Type: "uid", Value: ""}},
				{{Type: "dc", Value: "com"}},
			},
			wantStr: "cn=,ou=+uid=,dc=com",
		},
		"AllSpecialEscapes": {
			in:      `cn=\ \"\#\+\,\;\<\=\>\\\ `,
			want:    ldap.DN{{{Type: "cn", Value: ` "#+,;<=>\ `}}},
			wantStr: `cn=\ \"#\+\,\;\<=\>\\\ `,
		},
		"SingleEscapedSpace": {
			in:      `cn=\ `,
			want:    ldap.DN{{{Type: "cn", Value: " "}}},
			wantStr: `cn=\ `,
		},
		"LeadingHashAndTrailingSpace": {
			in:      `cn=\#foo\ `,
			want:    ldap.DN{{{Type: "cn", Value: "#foo "}}},
			wantStr: `cn=\#foo\ `,
		},
		"NonLeadingHashAndEquals": {
			in:      "cn=a#b=c#",
			want:    ldap.DN{{{Type: "cn", Value: "a#b=c#"}}},
			wantStr: "cn=a#b=c#",
		},
		"SpaceBeforeEscapedTrailingSpace": {
			in:      `cn=a \ `,
			want:    ldap.DN{{{Type: "cn", Value: "a  "}}},
			wantStr: `cn=a \ `,
		},
		"EscapedNUL": {
			in:      `cn=a\00b`,
			want:    ldap.DN{{{Type: "cn", Value: "a\x00b"}}},
			wantStr: `cn=a\00b`,
		},
		"EscapedInvalidUTF8Byte": {
			in:      `cn=\ff`,
			want:    ldap.DN{{{Type: "cn", Value: "\xff"}}},
			wantStr: `cn=\FF`,
		},
		"LowercaseHexString": {
			in:      "2.5.4.3=#0402abef,dc=com",
			want:    ldap.DN{{{Type: "2.5.4.3", BER: ber.RawValue{0x04, 0x02, 0xab, 0xef}}}, {{Type: "dc", Value: "com"}}},
			wantStr: "2.5.4.3=#0402ABEF,dc=com",
		},
		"KeystringWithDigitsAndHyphen": {
			in:      "x-attr-1=val",
			want:    ldap.DN{{{Type: "x-attr-1", Value: "val"}}},
			wantStr: "x-attr-1=val",
		},
		"SingleCharDescr": {
			in:      "C=US,L=NYC,O=Org",
			want:    ldap.DN{{{Type: "C", Value: "US"}}, {{Type: "L", Value: "NYC"}}, {{Type: "O", Value: "Org"}}},
			wantStr: "C=US,L=NYC,O=Org",
		},
	}

	for name, tc := range valid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !ldap.ValidDN(tc.in) {
				t.Errorf("ValidDN(%q) = false, want true", tc.in)
			}
			got, err := ldap.ParseDN(tc.in)
			if err != nil {
				t.Fatalf("ParseDN(%q) error = %v", tc.in, err)
			}
			if len(tc.want) == 0 {
				if len(got) != 0 {
					t.Errorf("ParseDN(%q) = %#v, want empty DN", tc.in, got)
				}
			} else if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParseDN(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
			if s := got.String(); s != tc.wantStr {
				t.Errorf("String() = %q, want %q", s, tc.wantStr)
			}
			reparsed, err := ldap.ParseDN(got.String())
			if err != nil {
				t.Fatalf("ParseDN(%q) error = %v", got.String(), err)
			}
			if !reflect.DeepEqual(reparsed, got) {
				t.Errorf("round-trip = %#v, want %#v", reparsed, got)
			}
		})
	}

	invalid := map[string]string{
		"MissingEquals":              "cn",
		"EmptyAttrType":              "=alice",
		"LeadingComma":               ",cn=alice",
		"TrailingComma":              "cn=alice,",
		"DoubleComma":                "cn=alice,,dc=com",
		"LeadingPlus":                "+cn=alice",
		"TrailingPlus":               "cn=alice+",
		"DoublePlus":                 "cn=alice++uid=a",
		"SpaceAfterComma":            "cn=alice, dc=com",
		"SpaceBeforeComma":           "cn=alice ,dc=com",
		"SpaceBeforeEquals":          "cn =alice",
		"SpaceAfterEquals":           "cn= alice",
		"SingleUnescapedSpace":       "cn= ",
		"EscapedSpaceThenTrailing":   `cn=a\  `,
		"AttrOptionNotAllowed":       "cn;lang-en=alice",
		"InvalidOIDSingleArc":        "1=alice",
		"InvalidOIDLeadingZero":      "01.2=alice",
		"InvalidAttrStartsWithDigit": "1cn=alice",
		"InvalidAttrUnderscore":      "cn_1=alice",
		"UnescapedQuote":             `cn=a"b`,
		"UnescapedSemi":              "cn=a;b",
		"UnescapedLT":                "cn=a<b",
		"UnescapedGT":                "cn=a>b",
		"UnescapedNUL":               "cn=a\x00b",
		"TrailingBackslash":          `cn=a\`,
		"InvalidEscapeLetter":        `cn=\z`,
		"IncompleteHexEscape":        `cn=\2`,
		"InvalidHexEscape":           `cn=\2g`,
		"EmptyHexString":             "cn=#",
		"EmptyHexStringBeforeComma":  "cn=#,dc=com",
		"OddHexString":               "cn=#04a",
		"InvalidHexStringChar":       "cn=#04zz",
		"HexStringWithSpace":         "cn=#04 02",
		"InvalidUTF8":                "cn=\xff",
		"InvalidUTF8Overlong":        "cn=\xc0\xaf",
		"InvalidUTF8Truncated":       "cn=\xc4",
	}

	for name, in := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if ldap.ValidDN(in) {
				t.Errorf("ValidDN(%q) = true, want false", in)
			}
			if got, err := ldap.ParseDN(in); err == nil {
				t.Errorf("ParseDN(%q) = %#v, want error", in, got)
			}
		})
	}
}

func TestMustParseDN(t *testing.T) {
	t.Parallel()

	want := ldap.DN{{{Type: "cn", Value: "alice"}}}
	if got := ldap.MustParseDN("cn=alice"); !reflect.DeepEqual(got, want) {
		t.Errorf("MustParseDN() = %#v, want %#v", got, want)
	}
	assertPanics(t, func() { ldap.MustParseDN("not-a-dn") })
}

func TestParseRDN(t *testing.T) {
	t.Parallel()

	valid := map[string]struct {
		in   string
		want ldap.RDN
	}{
		"Single": {
			in:   "cn=alice",
			want: ldap.RDN{{Type: "cn", Value: "alice"}},
		},
		"MultiValuedEscaped": {
			in: `OU=Sales+CN=J. Smith\, Jr.`,
			want: ldap.RDN{
				{Type: "OU", Value: "Sales"},
				{Type: "CN", Value: "J. Smith, Jr."},
			},
		},
	}
	for name, tc := range valid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !ldap.ValidRDN(tc.in) {
				t.Errorf("ValidRDN(%q) = false, want true", tc.in)
			}
			got, err := ldap.ParseRDN(tc.in)
			if err != nil {
				t.Fatalf("ParseRDN(%q) error = %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParseRDN(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
			if got.String() != tc.in {
				t.Errorf("String() = %q, want %q", got.String(), tc.in)
			}
		})
	}

	invalid := map[string]string{
		"Empty":      "",
		"Multiple":   "cn=alice,dc=com",
		"BadSyntax":  "cn=alice+",
		"Trailing":   "cn=alice,",
		"BadEscapes": `cn=\z`,
	}
	for name, in := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if ldap.ValidRDN(in) {
				t.Errorf("ValidRDN(%q) = true, want false", in)
			}
			if got, err := ldap.ParseRDN(in); err == nil {
				t.Errorf("ParseRDN(%q) = %#v, want error", in, got)
			}
		})
	}
}

func TestDN_Parent(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dn     ldap.DN
		want   ldap.DN
		wantOK bool
	}{
		"Empty":     {dn: nil, want: nil, wantOK: false},
		"SingleRDN": {dn: ldap.MustParseDN("dc=com"), want: nil, wantOK: true},
		"MultiRDN":  {dn: ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com"), want: ldap.MustParseDN("ou=users,dc=example,dc=com"), wantOK: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok := tc.dn.Parent()
			if ok != tc.wantOK || !got.Equal(tc.want) {
				t.Errorf("Parent() = (%#v, %t), want (%#v, %t)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestDN_Child(t *testing.T) {
	t.Parallel()

	base := ldap.MustParseDN("dc=example,dc=com")
	alice := base.Child(ldap.RDN{{Type: "ou", Value: "users"}}).Child(ldap.RDN{{Type: "uid", Value: "a,b+c"}})

	if got, want := alice.String(), `uid=a\,b\+c,ou=users,dc=example,dc=com`; got != want {
		t.Errorf("Child().String() = %q, want %q", got, want)
	}
	if got, want := base.String(), "dc=example,dc=com"; got != want {
		t.Errorf("base mutated to %q", got)
	}
}

func TestAttributeTypeAndValue(t *testing.T) {
	t.Parallel()

	t.Run("BERPrecedence", func(t *testing.T) {
		t.Parallel()
		a := ldap.AttributeTypeAndValue{
			Type:  "2.5.4.3",
			Value: "ignored",
			BER:   ber.RawValue{0x04, 0x02, 'H', 'i'},
		}
		if got, want := a.String(), "2.5.4.3=#04024869"; got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	})

	tests := map[string]struct {
		a, b     ldap.AttributeTypeAndValue
		wantEq   bool
		wantFold bool
	}{
		"Exact": {
			a:        ldap.AttributeTypeAndValue{Type: "cn", Value: "Alice"},
			b:        ldap.AttributeTypeAndValue{Type: "CN", Value: "Alice"},
			wantEq:   true,
			wantFold: true,
		},
		"CaseDiff": {
			a:        ldap.AttributeTypeAndValue{Type: "cn", Value: "Alice"},
			b:        ldap.AttributeTypeAndValue{Type: "cn", Value: "alice"},
			wantEq:   false,
			wantFold: true,
		},
		"UnicodeFold": {
			a:        ldap.AttributeTypeAndValue{Type: "cn", Value: "Über"},
			b:        ldap.AttributeTypeAndValue{Type: "cn", Value: "über"},
			wantEq:   false,
			wantFold: true,
		},
		"BERExact": {
			a:        ldap.AttributeTypeAndValue{Type: "1.2.3", Value: "ignored-a", BER: ber.RawValue{0x61}},
			b:        ldap.AttributeTypeAndValue{Type: "1.2.3", Value: "ignored-b", BER: ber.RawValue{0x61}},
			wantEq:   true,
			wantFold: true,
		},
		"BERNoFold": {
			a:        ldap.AttributeTypeAndValue{Type: "1.2.3", BER: ber.RawValue{0x61}},
			b:        ldap.AttributeTypeAndValue{Type: "1.2.3", BER: ber.RawValue{0x41}},
			wantEq:   false,
			wantFold: false,
		},
		"BERVsString": {
			a:        ldap.AttributeTypeAndValue{Type: "1.2.3", BER: ber.RawValue{0x61}},
			b:        ldap.AttributeTypeAndValue{Type: "1.2.3", Value: "a"},
			wantEq:   false,
			wantFold: false,
		},
	}
	for name, tc := range tests {
		t.Run("Equal/"+name, func(t *testing.T) {
			t.Parallel()
			if got := tc.a.Equal(tc.b); got != tc.wantEq {
				t.Errorf("Equal() = %t, want %t", got, tc.wantEq)
			}
			if got := tc.a.EqualFold(tc.b); got != tc.wantFold {
				t.Errorf("EqualFold() = %t, want %t", got, tc.wantFold)
			}
		})
	}
}

func TestDN_Equal(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		a, b string
		want bool
	}{
		"Empty":                {"", "", true},
		"AttrCaseInsensitive":  {"CN=Alice,DC=example,DC=com", "cn=Alice,dc=example,dc=com", true},
		"ValueCaseSensitive":   {"cn=Alice,dc=com", "cn=alice,dc=com", false},
		"EscapeNormalized":     {`cn=\41lice,dc=com`, "cn=Alice,dc=com", true},
		"MultiValuedReordered": {"ou=Sales+cn=Alice,dc=com", "CN=Alice+OU=Sales,DC=com", true},
		"MultiValuedDup":       {"cn=a+cn=a,dc=com", "cn=a+cn=b,dc=com", false},
		"HexVsString":          {"1.2.3=#61,dc=com", "1.2.3=a,dc=com", false},
		"HexCaseInsensitive":   {"1.2.3=#0a0b", "1.2.3=#0A0B", true},
		"DifferentLength":      {"ou=users,dc=com", "dc=com", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := ldap.MustParseDN(tc.a)
			b := ldap.MustParseDN(tc.b)
			if got := a.Equal(b); got != tc.want {
				t.Errorf("(%q).Equal(%q) = %t, want %t", tc.a, tc.b, got, tc.want)
			}
			if got := b.Equal(a); got != tc.want {
				t.Errorf("(%q).Equal(%q) = %t, want %t", tc.b, tc.a, got, tc.want)
			}
		})
	}

	t.Run("EqualFunc", func(t *testing.T) {
		t.Parallel()
		canonType := func(typ string) string {
			if strings.EqualFold(typ, "commonName") || typ == "2.5.4.3" {
				return "cn"
			}
			return strings.ToLower(typ)
		}
		aliasEq := func(a, b ldap.AttributeTypeAndValue) bool {
			return canonType(a.Type) == canonType(b.Type) && strings.EqualFold(a.Value, b.Value)
		}

		a := ldap.MustParseDN("commonName=Alice+OU=Sales,OU=Users,DC=Example,DC=COM")
		b := ldap.MustParseDN("ou=sales+2.5.4.3=alice,ou=users,dc=example,dc=com")
		if !a.EqualFunc(b, aliasEq) {
			t.Error("EqualFunc = false, want true")
		}
	})

	t.Run("RDN", func(t *testing.T) {
		t.Parallel()
		r1 := ldap.RDN{{Type: "OU", Value: "Sales"}, {Type: "cn", Value: "Alice"}}
		r2 := ldap.RDN{{Type: "CN", Value: "Alice"}, {Type: "ou", Value: "Sales"}}
		r3 := ldap.RDN{{Type: "CN", Value: "alice"}, {Type: "ou", Value: "sales"}}
		if !r1.Equal(r2) || r1.Equal(r3) {
			t.Error("RDN.Equal mismatch")
		}
		if !r1.EqualFunc(r3, ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("RDN.EqualFunc(EqualFold) = false, want true")
		}
	})
}

func TestDN_Suffix(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		dn, base string
		wantRel  ldap.DN
		wantOK   bool
	}{
		"Descendant":     {"uid=alice,ou=users,dc=example,dc=com", "OU=users,DC=example,DC=com", ldap.MustParseDN("uid=alice"), true},
		"Equal":          {"dc=example,dc=com", "DC=example,DC=com", nil, true},
		"EmptyBase":      {"uid=alice,dc=com", "", ldap.MustParseDN("uid=alice,dc=com"), true},
		"BothEmpty":      {"", "", nil, true},
		"BaseLonger":     {"dc=com", "dc=example,dc=com", nil, false},
		"NonMatching":    {"ou=groups,dc=example,dc=com", "ou=users,dc=example,dc=com", nil, false},
		"ValueCaseDiff":  {"ou=Users,dc=example,dc=com", "ou=users,dc=example,dc=com", nil, false},
		"MultiValuedRDN": {"uid=a,cn=b+ou=c,dc=com", "OU=c+CN=b,DC=com", ldap.MustParseDN("uid=a"), true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := ldap.MustParseDN(tc.dn)
			base := ldap.MustParseDN(tc.base)
			if got := d.HasSuffix(base); got != tc.wantOK {
				t.Errorf("HasSuffix() = %t, want %t", got, tc.wantOK)
			}
			rel, ok := d.CutSuffix(base)
			if ok != tc.wantOK || (ok && !rel.Equal(tc.wantRel)) {
				t.Errorf("CutSuffix() = (%#v, %t), want (%#v, %t)", rel, ok, tc.wantRel, tc.wantOK)
			}
		})
	}

	t.Run("Func", func(t *testing.T) {
		t.Parallel()
		d := ldap.MustParseDN("UID=Alice,OU=Users,DC=Example,DC=COM")
		base := ldap.MustParseDN("ou=users,dc=example,dc=com")
		if !d.HasSuffixFunc(base, ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("HasSuffixFunc(EqualFold) = false, want true")
		}
		rel, ok := d.CutSuffixFunc(base, ldap.AttributeTypeAndValue.EqualFold)
		if !ok || rel.String() != "UID=Alice" {
			t.Errorf("CutSuffixFunc() = (%q, %t), want (%q, true)", rel.String(), ok, "UID=Alice")
		}
	})
}

func TestDN_Normalize(t *testing.T) {
	t.Parallel()

	d1 := ldap.MustParseDN(`OU=Sales+CN=\41lice+1.2.3=#0a0b,DC=example,DC=com`)
	d2 := ldap.MustParseDN(`1.2.3=#0A0B+cn=Alice+ou=Sales,dc=example,dc=com`)

	n1 := d1.Normalize()
	n2 := d2.Normalize()
	want := "1.2.3=#0A0B+cn=Alice+ou=Sales,dc=example,dc=com"
	if n1.String() != want || n2.String() != want {
		t.Errorf("Normalize() = (%q, %q), want %q", n1.String(), n2.String(), want)
	}
	if d1[0][0].Type != "OU" {
		t.Errorf("original DN mutated: %#v", d1)
	}
	n1[0][0].BER[0] = 0xFF
	if d1[0][2].BER[0] != 0x0a {
		t.Errorf("original BER slice aliased: got %#x, want 0x0a", d1[0][2].BER[0])
	}

	if got, wantRDN := d1[0].Normalize().String(), "1.2.3=#0A0B+cn=Alice+ou=Sales"; got != wantRDN {
		t.Errorf("RDN.Normalize() = %q, want %q", got, wantRDN)
	}
}

func TestDN_Text(t *testing.T) {
	t.Parallel()

	const text = `cn=a\,b+uid=1,dc=com`
	want := ldap.MustParseDN(text)
	if got, err := want.MarshalText(); err != nil || string(got) != text {
		t.Errorf("MarshalText() = (%q, %v), want %q", got, err, text)
	}
	if got, err := want.AppendText([]byte("pre:")); err != nil || string(got) != "pre:"+text {
		t.Errorf("AppendText() = (%q, %v), want %q", got, err, "pre:"+text)
	}
	var got ldap.DN
	if err := got.UnmarshalText([]byte(text)); err != nil || !got.Equal(want) {
		t.Errorf("UnmarshalText() = (%q, %v), want %q", got, err, want)
	}
}

func TestRDN_Text(t *testing.T) {
	t.Parallel()

	const text = "ou=Sales+cn=Alice"
	want := ldap.MustParseDN(text)[0]
	if got, err := want.MarshalText(); err != nil || string(got) != text {
		t.Errorf("MarshalText() = (%q, %v), want %q", got, err, text)
	}
	if got, err := want.AppendText([]byte("pre:")); err != nil || string(got) != "pre:"+text {
		t.Errorf("AppendText() = (%q, %v), want %q", got, err, "pre:"+text)
	}
	var got ldap.RDN
	if err := got.UnmarshalText([]byte(text)); err != nil || !got.Equal(want) {
		t.Errorf("UnmarshalText() = (%q, %v), want %q", got, err, want)
	}
}
