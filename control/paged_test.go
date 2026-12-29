package control_test

import (
	"bytes"
	"math"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestPagedResults(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		val           control.PagedResults
		wire          []byte
		unmarshalOnly bool
	}{
		"InitialRequest": {
			val:  control.PagedResults{Size: 100},
			wire: []byte{0x30, 0x05, 0x02, 0x01, 0x64, 0x04, 0x00},
		},
		"WithCookie": {
			val:  control.PagedResults{Size: 10, Cookie: []byte("tok"), Critical: true},
			wire: []byte{0x30, 0x08, 0x02, 0x01, 0x0a, 0x04, 0x03, 't', 'o', 'k'},
		},
		"MaxSize": {
			val:  control.PagedResults{Size: math.MaxInt32},
			wire: []byte{0x30, 0x08, 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff, 0x04, 0x00},
		},

		// The BER restrictions of RFC 4511, section 5.1 do not apply to control
		// values.
		"IndefiniteLength": {
			val:           control.PagedResults{Size: 10},
			wire:          []byte{0x30, 0x80, 0x02, 0x01, 0x0a, 0x04, 0x00, 0x00, 0x00},
			unmarshalOnly: true,
		},
		"ConstructedCookie": {
			val:           control.PagedResults{Size: 10, Cookie: []byte("x")},
			wire:          []byte{0x30, 0x08, 0x02, 0x01, 0x0a, 0x24, 0x03, 0x04, 0x01, 'x'},
			unmarshalOnly: true,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if !tc.unmarshalOnly {
				got, err := tc.val.MarshalControl()
				if err != nil || got.Type != control.OIDPagedResults || got.Critical != tc.val.Critical || !bytes.Equal(got.Value, tc.wire) {
					t.Errorf("MarshalControl() = (%#v, %v), want value % X", got, err, tc.wire)
				}
			}

			ctrl := ldap.Control{Type: control.OIDPagedResults, Critical: tc.val.Critical, Value: tc.wire}
			got, err := ctrl.Unmarshal[control.PagedResults]()
			if err != nil || got.Size != tc.val.Size || got.Critical != tc.val.Critical || !bytes.Equal(got.Cookie, tc.val.Cookie) {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", got, err, tc.val)
			}
		})
	}

	t.Run("MarshalSizeOutOfRange", func(t *testing.T) {
		t.Parallel()
		if _, err := (control.PagedResults{Size: math.MaxInt32 + 1}).MarshalControl(); err == nil {
			t.Error("MarshalControl(MaxInt32+1) error = nil, want non-nil")
		}
	})

	invalid := map[string]ldap.Control{
		"WrongOID":            {Type: "1.2.3.4", Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00}},
		"AbsentValue":         {Type: control.OIDPagedResults},
		"NegativeSize":        {Type: control.OIDPagedResults, Value: []byte{0x30, 0x05, 0x02, 0x01, 0xff, 0x04, 0x00}},
		"SizeExceedsMaxInt32": {Type: control.OIDPagedResults, Value: []byte{0x30, 0x09, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00, 0x04, 0x00}},
		"TrailingBytes":       {Type: control.OIDPagedResults, Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00, 0x00}},
	}
	for name, ctrl := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ctrl.Unmarshal[control.PagedResults](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}
