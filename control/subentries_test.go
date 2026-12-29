package control_test

import (
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestSubentries(t *testing.T) {
	t.Parallel()

	// Exact octets from RFC 3672, section 3.
	tests := map[string]struct {
		val  control.Subentries
		wire ldap.Control
	}{
		"Visible": {
			val:  control.Subentries{Visible: true, Critical: true},
			wire: ldap.Control{Type: control.OIDSubentries, Critical: true, Value: []byte{0x01, 0x01, 0xff}},
		},
		"NotVisible": {
			val:  control.Subentries{},
			wire: ldap.Control{Type: control.OIDSubentries, Value: []byte{0x01, 0x01, 0x00}},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := tc.val.MarshalControl(); err != nil || !reflect.DeepEqual(got, tc.wire) {
				t.Errorf("MarshalControl() = (%#v, %v), want %#v", got, err, tc.wire)
			}
			if got, err := tc.wire.Unmarshal[control.Subentries](); err != nil || got != tc.val {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", got, err, tc.val)
			}
		})
	}

	invalid := map[string]ldap.Control{
		"WrongOID":      {Type: "1.2.3.4", Value: []byte{0x01, 0x01, 0xff}},
		"AbsentValue":   {Type: control.OIDSubentries},
		"EmptyValue":    {Type: control.OIDSubentries, Value: []byte{}},
		"WrongTag":      {Type: control.OIDSubentries, Value: []byte{0x02, 0x01, 0x01}},
		"TrailingBytes": {Type: control.OIDSubentries, Value: []byte{0x01, 0x01, 0xff, 0x00}},
	}
	for name, ctrl := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ctrl.Unmarshal[control.Subentries](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}
