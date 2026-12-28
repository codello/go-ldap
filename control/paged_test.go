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

	equalPaged := func(a, b control.PagedResults) bool {
		return a.Size == b.Size && a.Critical == b.Critical && bytes.Equal(a.Cookie, b.Cookie)
	}

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		testControlRoundTrip(t, map[string]controlRoundTripCase[control.PagedResults]{
			"InitialRequest": {
				in: control.PagedResults{Size: 100},
				wire: ldap.Control{
					Type:  control.OIDPagedResults,
					Value: []byte{0x30, 0x05, 0x02, 0x01, 0x64, 0x04, 0x00},
				},
			},
			"WithCookie": {
				in: control.PagedResults{Size: 10, Cookie: []byte("tok"), Critical: true},
				wire: ldap.Control{
					Type:     control.OIDPagedResults,
					Critical: true,
					Value:    []byte{0x30, 0x08, 0x02, 0x01, 0x0a, 0x04, 0x03, 't', 'o', 'k'},
				},
			},
			"CancelOrFinal": {
				in: control.PagedResults{Size: 0, Cookie: []byte{}},
				wire: ldap.Control{
					Type:  control.OIDPagedResults,
					Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00},
				},
			},
			"MaxSize": {
				in: control.PagedResults{Size: math.MaxInt32},
				wire: ldap.Control{
					Type:  control.OIDPagedResults,
					Value: []byte{0x30, 0x08, 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff, 0x04, 0x00},
				},
			},
		}, equalPaged)
	})

	t.Run("UnmarshalGeneralBER", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			value []byte
			want  control.PagedResults
		}{
			"IndefiniteLength": {
				value: []byte{0x30, 0x80, 0x02, 0x01, 0x0a, 0x04, 0x00, 0x00, 0x00},
				want:  control.PagedResults{Size: 10},
			},
			"ConstructedCookie": {
				value: []byte{0x30, 0x08, 0x02, 0x01, 0x0a, 0x24, 0x03, 0x04, 0x01, 'x'},
				want:  control.PagedResults{Size: 10, Cookie: []byte("x")},
			},
		}

		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctrl := ldap.Control{Type: control.OIDPagedResults, Value: tc.value}
				got, err := ctrl.Unmarshal[control.PagedResults]()
				if err != nil {
					t.Fatalf("Unmarshal() error = %v", err)
				}
				if !equalPaged(got, tc.want) {
					t.Errorf("Unmarshal() = %+v, want %+v", got, tc.want)
				}
			})
		}
	})

	t.Run("MarshalSizeOutOfRange", func(t *testing.T) {
		t.Parallel()

		if _, err := (control.PagedResults{Size: math.MaxInt32 + 1}).MarshalControl(); err == nil {
			t.Fatal("MarshalControl(MaxInt32+1) error = nil, want non-nil")
		}
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testControlUnmarshalErrors[control.PagedResults](t, map[string]ldap.Control{
			"WrongOID": {
				Type:  "1.2.3.4",
				Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00},
			},
			"AbsentValue": {
				Type: control.OIDPagedResults,
			},
			"NegativeSize": {
				Type:  control.OIDPagedResults,
				Value: []byte{0x30, 0x05, 0x02, 0x01, 0xff, 0x04, 0x00},
			},
			"SizeExceedsMaxInt32": {
				Type:  control.OIDPagedResults,
				Value: []byte{0x30, 0x09, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00, 0x04, 0x00},
			},
			"TrailingBytes": {
				Type:  control.OIDPagedResults,
				Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00, 0x00},
			},
			"Truncated": {
				Type:  control.OIDPagedResults,
				Value: []byte{0x30, 0x05, 0x02},
			},
		})
	})
}
