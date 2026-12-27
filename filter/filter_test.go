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

type filterWireCase struct {
	val     filter.Filter
	wire    []byte
	wantErr error
}

var filterWireTests = map[string]filterWireCase{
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

	marshalOnly := map[string]filterWireCase{
		"EmptyAnd":                  {val: &filter.And{}, wantErr: &ber.EncodeError{}},
		"EmptyOr":                   {val: &filter.Or{}, wantErr: &ber.EncodeError{}},
		"EmptySubstrings":           {val: &filter.Substrings{Attribute: "cn"}, wantErr: &ber.EncodeError{}},
		"ExtensibleMatchNoRuleAttr": {val: &filter.ExtensibleMatch{Value: []byte("x")}, wantErr: &ber.EncodeError{}},
	}

	unmarshalOnly := map[string]filterWireCase{
		"InitialNotFirst": {
			wire:    []byte{0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x81, 0x01, 'a', 0x80, 0x01, 'b'},
			wantErr: &ber.StructuralError{},
		},
		"DuplicateInitial": {
			wire:    []byte{0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x80, 0x01, 'a', 0x80, 0x01, 'b'},
			wantErr: &ber.StructuralError{},
		},
		"AnyAfterFinal": {
			wire:    []byte{0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x82, 0x01, 'a', 0x81, 0x01, 'b'},
			wantErr: &ber.StructuralError{},
		},
		"DuplicateFinal": {
			wire:    []byte{0xa4, 0x0c, 0x04, 0x02, 'c', 'n', 0x30, 0x06, 0x82, 0x01, 'a', 0x82, 0x01, 'b'},
			wantErr: &ber.StructuralError{},
		},
		"ExtensibleMatchNoRuleAttr": {
			wire:    []byte{0xa9, 0x03, 0x83, 0x01, 'x'},
			wantErr: &ber.StructuralError{},
		},
		// Not wrapping unknown filter tag [10] (0x8a).
		"UnknownNestedAlternative": {
			wire: []byte{0xa2, 0x03, 0x8a, 0x01, 0x00},
			val:  &filter.Not{Filter: nil},
		},
	}

	runMarshal := func(t *testing.T, tests map[string]filterWireCase) {
		t.Helper()
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := tc.val
				got, err := ber.Marshal(&f, ldap.EncodingOptions)
				if tc.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) {
						t.Errorf("Marshal() error = %v, want %T", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Marshal() error = %v", err)
				}
				if !bytes.Equal(got, tc.wire) {
					t.Errorf("Marshal() =\n  % x\nwant:\n  % x", got, tc.wire)
				}
			})
		}
	}

	runUnmarshal := func(t *testing.T, tests map[string]filterWireCase) {
		t.Helper()
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var got filter.Filter
				err := ber.Unmarshal(tc.wire, &got, ldap.EncodingOptions)
				if tc.wantErr != nil {
					if !errors.As(err, reflect.New(reflect.TypeOf(tc.wantErr)).Interface()) {
						t.Errorf("Unmarshal() error = %v, want %T", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if !reflect.DeepEqual(got, tc.val) {
					t.Errorf("Unmarshal() = %#v, want %#v", got, tc.val)
				}
			})
		}
	}

	t.Run("Marshal", func(t *testing.T) {
		t.Parallel()
		runMarshal(t, filterWireTests)
		runMarshal(t, marshalOnly)
	})
	t.Run("Unmarshal", func(t *testing.T) {
		t.Parallel()
		runUnmarshal(t, filterWireTests)
		runUnmarshal(t, unmarshalOnly)
	})
}
