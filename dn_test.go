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
			in: `CN=Lu\C4\8Di\C4\87`,
			want: ldap.DN{
				{{Type: "CN", Value: "Lučić"}},
			},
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
			in: `cn=\ \"\#\+\,\;\<\=\>\\\ `,
			want: ldap.DN{
				{{Type: "cn", Value: ` "#+,;<=>\ `}},
			},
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
				t.Fatalf("ParseDN(%q) unexpected error: %v", tc.in, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("ParseDN(%q) = %#v, want %#v", tc.in, got, tc.want)
			}
			if s := got.String(); s != tc.wantStr {
				t.Errorf("String() = %q, want %q", s, tc.wantStr)
			}
			// Formatted output must parse back to the exact same DN.
			reparsed, err := ldap.ParseDN(got.String())
			if err != nil {
				t.Fatalf("ParseDN(got.String()=%q) error: %v", got.String(), err)
			}
			if !reflect.DeepEqual(reparsed, got) {
				t.Errorf("round-trip = %#v, want %#v", reparsed, got)
			}
		})
	}
}

func TestParseDN_Invalid(t *testing.T) {
	t.Parallel()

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
		t.Run(name, func(t *testing.T) {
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

func TestParseRDN(t *testing.T) {
	t.Parallel()

	t.Run("Valid", func(t *testing.T) {
		t.Parallel()
		in := `OU=Sales+CN=J. Smith\, Jr.`
		if !ldap.ValidRDN(in) {
			t.Fatalf("ValidRDN(%q) = false, want true", in)
		}
		got, err := ldap.ParseRDN(in)
		if err != nil {
			t.Fatalf("ParseRDN(%q) error: %v", in, err)
		}
		want := ldap.RDN{
			{Type: "OU", Value: "Sales"},
			{Type: "CN", Value: "J. Smith, Jr."},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ParseRDN(%q) = %#v, want %#v", in, got, want)
		}
		if got.String() != in {
			t.Errorf("String() = %q, want %q", got.String(), in)
		}
	})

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
			} else if !strings.HasPrefix(err.Error(), "ldap: invalid RDN:") {
				t.Errorf("ParseRDN(%q) error = %q, want prefix %q", in, err.Error(), "ldap: invalid RDN:")
			}
		})
	}
}

func TestMustParseDN_Panics(t *testing.T) {
	t.Parallel()

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("MustParseDN(invalid) did not panic")
		}
	}()
	ldap.MustParseDN("not-a-dn")
}

func TestDN_Hierarchy(t *testing.T) {
	t.Parallel()

	base := ldap.MustParseDN("dc=example,dc=com")
	users := base.Child(ldap.RDN{{Type: "ou", Value: "users"}})
	alice := users.Child(ldap.RDN{{Type: "uid", Value: "a,b+c"}})

	if got, want := alice.String(), `uid=a\,b\+c,ou=users,dc=example,dc=com`; got != want {
		t.Errorf("alice.String() = %q, want %q", got, want)
	}
	// Child must not mutate parent.
	if got, want := base.String(), "dc=example,dc=com"; got != want {
		t.Errorf("base mutated to %q", got)
	}

	// Walk parents to root.
	var chain []string
	cur := alice
	for {
		p, ok := cur.Parent()
		if !ok {
			break
		}
		chain = append(chain, p.String())
		cur = p
	}
	wantChain := []string{
		"ou=users,dc=example,dc=com",
		"dc=example,dc=com",
		"dc=com",
		"",
	}
	if !reflect.DeepEqual(chain, wantChain) {
		t.Errorf("parent chain = %q, want %q", chain, wantChain)
	}
}

func TestDN_EqualAndSuffix(t *testing.T) {
	t.Parallel()

	eqTests := map[string]struct {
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
	for name, tc := range eqTests {
		t.Run("Equal/"+name, func(t *testing.T) {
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

	t.Run("LargeMultiValuedRDN", func(t *testing.T) {
		t.Parallel()
		// Exercise the >64 entry fallback path in RDN.Equal.
		var r1, r2 ldap.RDN
		for i := range 70 {
			atv := ldap.AttributeTypeAndValue{Type: "cn", Value: strings.Repeat("a", i+1)}
			r1 = append(r1, atv)
			r2 = append(ldap.RDN{atv}, r2...)
		}
		if !r1.Equal(r2) {
			t.Error("reversed 70-entry RDN should be equal")
		}
		r2[35].Value = "different"
		if r1.Equal(r2) {
			t.Error("modified 70-entry RDN should not be equal")
		}
	})

	cutTests := map[string]struct {
		dn, base string
		wantRel  string
		wantOK   bool
	}{
		"Descendant":     {"uid=alice,ou=users,dc=example,dc=com", "OU=users,DC=example,DC=com", "uid=alice", true},
		"Equal":          {"dc=example,dc=com", "DC=example,DC=com", "", true},
		"EmptyBase":      {"uid=alice,dc=com", "", "uid=alice,dc=com", true},
		"BothEmpty":      {"", "", "", true},
		"BaseLonger":     {"dc=com", "dc=example,dc=com", "", false},
		"NonMatching":    {"ou=groups,dc=example,dc=com", "ou=users,dc=example,dc=com", "", false},
		"ValueCaseDiff":  {"ou=Users,dc=example,dc=com", "ou=users,dc=example,dc=com", "", false},
		"MultiValuedRDN": {"uid=a,cn=b+ou=c,dc=com", "OU=c+CN=b,DC=com", "uid=a", true},
	}
	for name, tc := range cutTests {
		t.Run("CutSuffix/"+name, func(t *testing.T) {
			t.Parallel()
			d := ldap.MustParseDN(tc.dn)
			base := ldap.MustParseDN(tc.base)
			if got := d.HasSuffix(base); got != tc.wantOK {
				t.Errorf("HasSuffix = %t, want %t", got, tc.wantOK)
			}
			rel, ok := d.CutSuffix(base)
			if ok != tc.wantOK {
				t.Fatalf("CutSuffix ok = %t, want %t", ok, tc.wantOK)
			}
			if ok && rel.String() != tc.wantRel {
				t.Errorf("CutSuffix rel = %q, want %q", rel.String(), tc.wantRel)
			}
		})
	}

	t.Run("CustomEqualFunc", func(t *testing.T) {
		t.Parallel()
		// Case-insensitive value matching plus cn/commonName alias.
		canonType := func(typ string) string {
			if strings.EqualFold(typ, "commonName") || typ == "2.5.4.3" {
				return "cn"
			}
			return strings.ToLower(typ)
		}
		foldEq := func(a, b ldap.AttributeTypeAndValue) bool {
			return canonType(a.Type) == canonType(b.Type) && strings.EqualFold(a.Value, b.Value)
		}

		d := ldap.MustParseDN("commonName=Alice+OU=Sales,OU=Users,DC=Example,DC=COM")
		base := ldap.MustParseDN("ou=users,dc=example,dc=com")
		wantEqual := ldap.MustParseDN("ou=sales+2.5.4.3=alice,ou=users,dc=example,dc=com")

		if !d.EqualFunc(wantEqual, foldEq) {
			t.Error("EqualFunc = false, want true")
		}
		if !d.HasSuffixFunc(base, foldEq) {
			t.Error("HasSuffixFunc = false, want true")
		}
		rel, ok := d.CutSuffixFunc(base, foldEq)
		if !ok || rel.String() != "commonName=Alice+OU=Sales" {
			t.Errorf("CutSuffixFunc = (%q, %t), want (%q, true)", rel.String(), ok, "commonName=Alice+OU=Sales")
		}
	})

	t.Run("EqualFold", func(t *testing.T) {
		t.Parallel()
		d := ldap.MustParseDN("UID=Alice,OU=Users,DC=Example,DC=COM")
		base := ldap.MustParseDN("ou=users,dc=example,dc=com")
		if !d.HasSuffixFunc(base, ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("HasSuffixFunc(EqualFold) = false, want true")
		}
		if !d.EqualFunc(ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com"), ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("EqualFunc(EqualFold) = false, want true")
		}
		berDN := ldap.MustParseDN("1.2.3=#61")
		strDN := ldap.MustParseDN("1.2.3=A")
		if berDN.EqualFunc(strDN, ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("EqualFold matched BER against string value")
		}
		if !berDN.EqualFunc(ldap.MustParseDN("1.2.3=#61"), ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("EqualFold failed on identical BER")
		}
		if berDN.EqualFunc(ldap.MustParseDN("1.2.3=#41"), ldap.AttributeTypeAndValue.EqualFold) {
			t.Error("EqualFold folded BER bytes")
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
	if n1.String() != want {
		t.Errorf("n1.String() = %q, want %q", n1.String(), want)
	}
	if n2.String() != want {
		t.Errorf("n2.String() = %q, want %q", n2.String(), want)
	}
	// Normalize must not mutate or alias original DN.
	if d1[0][0].Type != "OU" {
		t.Errorf("original DN mutated: %#v", d1)
	}
	n1[0][0].BER[0] = 0xFF
	if d1[0][2].BER[0] != 0x0a {
		t.Errorf("original BER slice aliased: got %#x", d1[0][2].BER[0])
	}

	if got := (ldap.DN(nil)).Normalize(); got != nil {
		t.Errorf("empty DN.Normalize() = %#v, want nil", got)
	}
}

func TestDN_TextMarshaling(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]ldap.DN{
		"Empty":   nil,
		"Simple":  ldap.MustParseDN("uid=alice,dc=example,dc=com"),
		"Escaped": ldap.MustParseDN(`cn=a\,b+uid=1,dc=com`),
	} {
		t.Run("DN/"+name, func(t *testing.T) {
			t.Parallel()
			data, err := want.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText error: %v", err)
			}
			if string(data) != want.String() {
				t.Errorf("MarshalText = %q, want %q", data, want.String())
			}
			appended, err := want.AppendText([]byte("dn:"))
			if err != nil {
				t.Fatalf("AppendText error: %v", err)
			}
			if string(appended) != "dn:"+want.String() {
				t.Errorf("AppendText = %q, want %q", appended, "dn:"+want.String())
			}
			var got ldap.DN
			if err := got.UnmarshalText(data); err != nil {
				t.Fatalf("UnmarshalText(%q) error: %v", data, err)
			}
			if !got.Equal(want) {
				t.Errorf("UnmarshalText = %v, want %v", got, want)
			}
		})
	}

	t.Run("DN/UnmarshalErrorPreservesReceiver", func(t *testing.T) {
		t.Parallel()
		d := ldap.MustParseDN("cn=alice")
		if err := d.UnmarshalText([]byte("invalid")); err == nil {
			t.Fatal("UnmarshalText(invalid) = nil, want error")
		}
		if d.String() != "cn=alice" {
			t.Errorf("receiver mutated: %q", d.String())
		}
	})

	t.Run("RDN", func(t *testing.T) {
		t.Parallel()
		want, err := ldap.ParseRDN("ou=Sales+cn=Alice")
		if err != nil {
			t.Fatalf("ParseRDN error: %v", err)
		}
		data, err := want.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText error: %v", err)
		}
		if string(data) != want.String() {
			t.Errorf("MarshalText = %q, want %q", data, want.String())
		}
		appended, err := want.AppendText([]byte("rdn:"))
		if err != nil {
			t.Fatalf("AppendText error: %v", err)
		}
		if string(appended) != "rdn:"+want.String() {
			t.Errorf("AppendText = %q, want %q", appended, "rdn:"+want.String())
		}
		var got ldap.RDN
		if err := got.UnmarshalText(data); err != nil {
			t.Fatalf("UnmarshalText error: %v", err)
		}
		if !got.Equal(want) {
			t.Errorf("UnmarshalText = %v, want %v", got, want)
		}
		if err := got.UnmarshalText([]byte("cn=a,dc=com")); err == nil {
			t.Fatal("UnmarshalText(DN) = nil, want error")
		}
		if !got.Equal(want) {
			t.Errorf("RDN receiver mutated on error: %v", got)
		}
	})
}

func BenchmarkValidDN(b *testing.B) {
	const s = `uid=alice,ou=users,dc=example,dc=com`
	for b.Loop() {
		if !ldap.ValidDN(s) {
			b.Fatal("expected valid")
		}
	}
}

func BenchmarkParseDN(b *testing.B) {
	const s = `uid=alice,ou=users,dc=example,dc=com`
	for b.Loop() {
		if _, err := ldap.ParseDN(s); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDN_Equal(b *testing.B) {
	a := ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")
	c := ldap.MustParseDN("UID=alice,OU=users,DC=example,DC=com")
	for b.Loop() {
		if !a.Equal(c) {
			b.Fatal("expected equal")
		}
	}
}

func BenchmarkDN_CutSuffix(b *testing.B) {
	d := ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")
	base := ldap.MustParseDN("OU=users,DC=example,DC=com")
	for b.Loop() {
		if _, ok := d.CutSuffix(base); !ok {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkDN_String(b *testing.B) {
	d := ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")
	for b.Loop() {
		if d.String() == "" {
			b.Fatal("empty")
		}
	}
}

func FuzzParseDN(f *testing.F) {
	seeds := []string{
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
	}
	for _, s := range seeds {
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
