package control_test

import (
	"bytes"
	"reflect"
	"testing"

	"codello.dev/ldap"
)

type controlRoundTripCase[T any] struct {
	in   T
	wire ldap.Control
}

// testControlRoundTrip verifies MarshalControl, Control.Unmarshal, and
// LookupControl for each case. If equal is nil, reflect.DeepEqual is used.
func testControlRoundTrip[T ldap.ControlMarshaler, PT interface {
	*T
	ldap.ControlUnmarshaler
}](t *testing.T, cases map[string]controlRoundTripCase[T], equal func(a, b T) bool) {
	t.Helper()
	if equal == nil {
		equal = func(a, b T) bool { return reflect.DeepEqual(a, b) }
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctrl, err := tc.in.MarshalControl()
			if err != nil {
				t.Fatalf("MarshalControl() error = %v", err)
			}
			if ctrl.Type != tc.wire.Type || ctrl.Critical != tc.wire.Critical ||
				(ctrl.Value == nil) != (tc.wire.Value == nil) || !bytes.Equal(ctrl.Value, tc.wire.Value) {
				t.Errorf("MarshalControl() = %#v, want %#v", ctrl, tc.wire)
			}

			got, err := ctrl.Unmarshal[T, PT]()
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !equal(got, tc.in) {
				t.Errorf("Unmarshal() = %#v, want %#v", got, tc.in)
			}

			looked, ok, err := ldap.LookupControl[T, PT]([]ldap.Control{ctrl})
			if err != nil || !ok || !equal(looked, tc.in) {
				t.Errorf("LookupControl() = (%#v, %t, %v), want (%#v, true, nil)", looked, ok, err, tc.in)
			}
		})
	}
}

// testControlUnmarshalErrors verifies that Control.Unmarshal returns an error
// for each case.
func testControlUnmarshalErrors[T any, PT interface {
	*T
	ldap.ControlUnmarshaler
}](t *testing.T, cases map[string]ldap.Control) {
	t.Helper()
	for name, ctrl := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ctrl.Unmarshal[T, PT](); err == nil {
				t.Fatal("Unmarshal() error = nil, want non-nil")
			}
		})
	}
}
