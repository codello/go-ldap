package ldap_test

import (
	"testing"

	"codello.dev/ldap"
)

func BenchmarkValidDN(b *testing.B) {
	cases := []struct {
		name  string
		s     string
		valid bool
	}{
		{"Simple", "uid=alice,ou=users,dc=example,dc=com", true},
		{"Escaped", `CN=James \"Jim\" Smith\, III,OU=Sales+UID=jsmith,DC=example,DC=com`, true},
		{"Invalid", "uid=alice,ou=bad\\z,dc=example,dc=com", false},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.s)))
			for b.Loop() {
				if ldap.ValidDN(tc.s) != tc.valid {
					b.Fatalf("ValidDN(%q) != %t", tc.s, tc.valid)
				}
			}
		})
	}
}

func BenchmarkParseDN(b *testing.B) {
	cases := []struct {
		name string
		s    string
	}{
		{"Simple", "uid=alice,ou=users,dc=example,dc=com"},
		{"Escaped", `CN=James \"Jim\" Smith\, III,OU=Sales+UID=jsmith,DC=example,DC=com`},
		{"BER", "2.5.4.3=#0405416C696365,ou=users,dc=example,dc=com"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.s)))
			for b.Loop() {
				if _, err := ldap.ParseDN(tc.s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDN_Equal(b *testing.B) {
	cases := []struct {
		name string
		a, c ldap.DN
	}{
		{
			name: "Simple",
			a:    ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com"),
			c:    ldap.MustParseDN("UID=alice,OU=users,DC=example,DC=com"),
		},
		{
			name: "MultiValued",
			a:    ldap.MustParseDN("ou=Sales+cn=Alice+uid=1,dc=example,dc=com"),
			c:    ldap.MustParseDN("UID=1+CN=Alice+OU=Sales,DC=example,DC=com"),
		},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if !tc.a.Equal(tc.c) {
					b.Fatal("expected equal")
				}
			}
		})
	}
}

func BenchmarkDN_CutSuffix(b *testing.B) {
	d := ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")
	base := ldap.MustParseDN("OU=users,DC=example,DC=com")
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := d.CutSuffix(base); !ok {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkDN_String(b *testing.B) {
	cases := []struct {
		name string
		dn   ldap.DN
	}{
		{"Simple", ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")},
		{"Escaped", ldap.MustParseDN(`CN=James \"Jim\" Smith\, III,OU=Sales+UID=jsmith,DC=example,DC=com`)},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			want := tc.dn.String()
			b.ReportAllocs()
			b.SetBytes(int64(len(want)))
			for b.Loop() {
				if tc.dn.String() == "" {
					b.Fatal("empty")
				}
			}
		})
	}
}
