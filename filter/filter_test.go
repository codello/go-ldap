package filter_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

// filterWireTests holds filters and their encodings.
var filterWireTests = map[string]struct {
	val  filter.Filter
	wire []byte
}{
	"Present": {
		val:  &filter.Present{Attribute: "objectClass"},
		wire: []byte{0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's'},
	},
	"Equal": {
		val:  &filter.Equal{Attribute: "cn", Value: []byte("a")},
		wire: []byte{0xa3, 0x07, 0x04, 0x02, 'c', 'n', 0x04, 0x01, 'a'},
	},
	"GreaterOrEqual": {
		val:  &filter.GreaterOrEqual{Attribute: "n", Value: []byte("1")},
		wire: []byte{0xa5, 0x06, 0x04, 0x01, 'n', 0x04, 0x01, '1'},
	},
	"LessOrEqual": {
		val:  &filter.LessOrEqual{Attribute: "n", Value: []byte("9")},
		wire: []byte{0xa6, 0x06, 0x04, 0x01, 'n', 0x04, 0x01, '9'},
	},
	"ApproxMatch": {
		val:  &filter.ApproxMatch{Attribute: "cn", Value: []byte("al")},
		wire: []byte{0xa8, 0x08, 0x04, 0x02, 'c', 'n', 0x04, 0x02, 'a', 'l'},
	},
	"Substrings": {
		val: &filter.Substrings{
			Attribute: "cn",
			Initial:   []byte("a"),
			Any:       [][]byte{[]byte("b"), []byte("c")},
			Final:     []byte("d"),
		},
		wire: []byte{0xa4, 0x12, 0x04, 0x02, 'c', 'n', 0x30, 0x0c, 0x80, 0x01, 'a', 0x81, 0x01, 'b', 0x81, 0x01, 'c', 0x82, 0x01, 'd'},
	},
	"SubstringsEmptyInitialAndFinal": {
		val: &filter.Substrings{
			Attribute: "cn",
			Initial:   []byte{},
			Final:     []byte{},
		},
		wire: []byte{0xa4, 0x0a, 0x04, 0x02, 'c', 'n', 0x30, 0x04, 0x80, 0x00, 0x82, 0x00},
	},
	"ExtensibleMatchAttributeOnly": {
		val:  &filter.ExtensibleMatch{Attribute: "cn", Value: []byte("x")},
		wire: []byte{0xa9, 0x07, 0x82, 0x02, 'c', 'n', 0x83, 0x01, 'x'},
	},
	"ExtensibleMatchRuleOnly": {
		val:  &filter.ExtensibleMatch{MatchingRule: "2.5.13.5", Value: []byte("x")},
		wire: []byte{0xa9, 0x0d, 0x81, 0x08, '2', '.', '5', '.', '1', '3', '.', '5', 0x83, 0x01, 'x'},
	},
	"ExtensibleMatchFull": {
		val: &filter.ExtensibleMatch{
			MatchingRule: "2.5.13.2",
			Attribute:    "cn",
			Value:        []byte("a"),
			DNAttributes: true,
		},
		wire: []byte{0xa9, 0x14, 0x81, 0x08, '2', '.', '5', '.', '1', '3', '.', '2', 0x82, 0x02, 'c', 'n', 0x83, 0x01, 'a', 0x84, 0x01, 0xff},
	},
	"NestedAndOrNot": {
		val: &filter.And{
			&filter.Or{
				&filter.Present{Attribute: "a"},
				&filter.Present{Attribute: "b"},
			},
			&filter.Not{Filter: &filter.Present{Attribute: "c"}},
		},
		wire: []byte{0xa0, 0x0d, 0xa1, 0x06, 0x87, 0x01, 'a', 0x87, 0x01, 'b', 0xa2, 0x03, 0x87, 0x01, 'c'},
	},
}

func TestFilter_Wire(t *testing.T) {
	t.Parallel()

	for name, tc := range filterWireTests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := ber.Marshal(&tc.val, ldap.EncodingOptions); err != nil || !bytes.Equal(got, tc.wire) {
				t.Errorf("Marshal() = (% x, %v), want % x", got, err, tc.wire)
			}
			var got filter.Filter
			if err := ber.Unmarshal(tc.wire, &got, ldap.EncodingOptions); err != nil || !reflect.DeepEqual(got, tc.val) {
				t.Errorf("Unmarshal() = (%#v, %v), want %#v", got, err, tc.val)
			}
		})
	}

	t.Run("UnknownNestedAlternative", func(t *testing.T) {
		t.Parallel()
		// not [2] with the unknown filter alternative [10].
		var got filter.Filter
		err := ber.Unmarshal([]byte{0xa2, 0x03, 0x8a, 0x01, 0x00}, &got, ldap.EncodingOptions)
		if want := (&filter.Not{}); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("Unmarshal() = (%#v, %v), want %#v", got, err, want)
		}
	})

	invalidValues := map[string]filter.Filter{
		"EmptyAnd":                  &filter.And{},
		"EmptyOr":                   &filter.Or{},
		"EmptySubstrings":           &filter.Substrings{Attribute: "cn"},
		"ExtensibleMatchNoRuleAttr": &filter.ExtensibleMatch{Value: []byte("x")},
	}
	for name, f := range invalidValues {
		t.Run("InvalidMarshal/"+name, func(t *testing.T) {
			t.Parallel()
			_, err := ber.Marshal(&f, ldap.EncodingOptions)
			if _, ok := errors.AsType[*ber.EncodeError](err); !ok {
				t.Errorf("Marshal() error = %v, want *ber.EncodeError", err)
			}
		})
	}

	invalidWires := map[string][]byte{
		"InitialNotFirst":           {0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x81, 0x01, 'a', 0x80, 0x01, 'b'},
		"DuplicateInitial":          {0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x80, 0x01, 'a', 0x80, 0x01, 'b'},
		"AnyAfterFinal":             {0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x82, 0x01, 'a', 0x81, 0x01, 'b'},
		"DuplicateFinal":            {0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x82, 0x01, 'a', 0x82, 0x01, 'b'},
		"ExtensibleMatchNoRuleAttr": {0xa9, 0x03, 0x83, 0x01, 'x'},
	}
	for name, wire := range invalidWires {
		t.Run("InvalidUnmarshal/"+name, func(t *testing.T) {
			t.Parallel()
			var got filter.Filter
			err := ber.Unmarshal(wire, &got, ldap.EncodingOptions)
			if _, ok := errors.AsType[*ber.StructuralError](err); !ok {
				t.Errorf("Unmarshal() = (%#v, %v), want *ber.StructuralError", got, err)
			}
		})
	}
}
