package control_test

import (
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestManageDsaIT(t *testing.T) {
	t.Parallel()

	for _, critical := range []bool{false, true} {
		val := control.ManageDsaIT{Critical: critical}
		wire := ldap.Control{Type: control.OIDManageDsaIT, Critical: critical}

		if got, err := val.MarshalControl(); err != nil || !reflect.DeepEqual(got, wire) {
			t.Errorf("%+v.MarshalControl() = (%#v, %v), want %#v", val, got, err, wire)
		}
		if got, err := wire.Unmarshal[control.ManageDsaIT](); err != nil || got != val {
			t.Errorf("%+v.Unmarshal() = (%+v, %v), want %+v", wire, got, err, val)
		}
	}

	invalid := map[string]ldap.Control{
		"WrongOID":      {Type: "1.2.3.4"},
		"EmptyValue":    {Type: control.OIDManageDsaIT, Value: []byte{}},
		"NonEmptyValue": {Type: control.OIDManageDsaIT, Value: []byte("x")},
	}
	for name, ctrl := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ctrl.Unmarshal[control.ManageDsaIT](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}
