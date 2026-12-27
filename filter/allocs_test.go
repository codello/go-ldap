//go:build !race

package filter_test

import (
	"testing"

	"codello.dev/ldap/filter"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	t.Run("AppendText", func(t *testing.T) {
		f := &filter.And{
			&filter.Present{Attribute: "objectClass"},
			&filter.Equal{Attribute: "cn", Value: []byte("Parens (test) * \\\x00\xff\uFFFD")},
			&filter.Substrings{
				Attribute: "cn",
				Initial:   []byte("a"),
				Any:       [][]byte{[]byte("b(c)"), []byte("d")},
				Final:     []byte("e"),
			},
			&filter.Or{
				&filter.GreaterOrEqual{Attribute: "n", Value: []byte("1")},
				&filter.LessOrEqual{Attribute: "n", Value: []byte("9")},
				&filter.ApproxMatch{Attribute: "cn", Value: []byte("alice")},
				&filter.Not{Filter: &filter.ExtensibleMatch{
					Attribute:    "cn",
					MatchingRule: "2.5.13.5",
					Value:        []byte("alice"),
					DNAttributes: true,
				}},
			},
		}

		buf := make([]byte, 0, 256)
		assertZeroAllocs(t, func() {
			var err error
			if buf, err = f.AppendText(buf[:0]); err != nil {
				t.Fatal(err)
			}
		})
	})
}
