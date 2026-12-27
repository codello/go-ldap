package filter_test

import (
	"testing"

	"codello.dev/ldap/filter"
)

func TestFilter_Text(t *testing.T) {
	t.Parallel()

	tests := map[string]filter.Filter{
		"And":             &filter.And{&filter.Present{Attribute: "a"}},
		"Or":              &filter.Or{&filter.Present{Attribute: "a"}},
		"Not":             &filter.Not{Filter: &filter.Present{Attribute: "a"}},
		"Equal":           &filter.Equal{Attribute: "cn", Value: []byte("a")},
		"Substrings":      &filter.Substrings{Attribute: "cn", Initial: []byte("a")},
		"GreaterOrEqual":  &filter.GreaterOrEqual{Attribute: "n", Value: []byte("1")},
		"LessOrEqual":     &filter.LessOrEqual{Attribute: "n", Value: []byte("9")},
		"Present":         &filter.Present{Attribute: "cn"},
		"ApproxMatch":     &filter.ApproxMatch{Attribute: "cn", Value: []byte("a")},
		"ExtensibleMatch": &filter.ExtensibleMatch{Attribute: "cn", Value: []byte("a")},
	}

	for name, f := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			want := f.String()
			appended, err := f.AppendText([]byte("pre:"))
			if err != nil {
				t.Fatalf("AppendText() error = %v", err)
			}
			if string(appended) != "pre:"+want {
				t.Errorf("AppendText() = %q, want %q", appended, "pre:"+want)
			}
			marshaled, err := f.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText() error = %v", err)
			}
			if string(marshaled) != want {
				t.Errorf("MarshalText() = %q, want %q", marshaled, want)
			}
		})
	}
}
