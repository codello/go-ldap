package filter_test

import (
	"testing"

	"codello.dev/ldap/filter"
)

var benchFilters = []struct {
	name string
	raw  string
}{
	{"Simple", "(uid=alice)"},
	{"Substrings", "(cn=Alice*Example*Jr)"},
	{"Escaped", `(cn=Parens \28test\29 \2a \5c)`},
	{"Compound", "(&(objectClass=inetOrgPerson)(|(uid=alice)(mail=alice@example.com)))"},
}

func BenchmarkParse(b *testing.B) {
	for _, tc := range benchFilters {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.raw)))
			for b.Loop() {
				if _, err := filter.Parse(tc.raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFilter_String(b *testing.B) {
	for _, tc := range benchFilters {
		b.Run(tc.name, func(b *testing.B) {
			f, err := filter.Parse(tc.raw)
			if err != nil {
				b.Fatal(err)
			}
			want := f.String()
			b.ReportAllocs()
			b.SetBytes(int64(len(want)))
			for b.Loop() {
				if f.String() == "" {
					b.Fatal("empty")
				}
			}
		})
	}
}
