package control_test

import (
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestProxiedAuthz(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id   ldap.AuthzID
		wire []byte
	}{
		"Anonymous": {ldap.AuthzID{}, []byte{}},
		"User":      {ldap.UserAuthzID("alice"), []byte("u:alice")},
		"DN":        {ldap.DNAuthzID(ldap.MustParseDN("uid=alice,dc=com")), []byte("dn:uid=alice,dc=com")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			val := control.ProxiedAuthz{AuthzID: tc.id}
			wire := ldap.Control{Type: control.OIDProxiedAuthz, Critical: true, Value: tc.wire}
			if got, err := val.MarshalControl(); err != nil || !reflect.DeepEqual(got, wire) {
				t.Errorf("MarshalControl() = (%#v, %v), want %#v", got, err, wire)
			}
			if got, err := wire.Unmarshal[control.ProxiedAuthz](); err != nil || got != val {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", got, err, val)
			}
		})
	}

	invalid := map[string]ldap.Control{
		"WrongOID":       {Type: "1.2.3.4", Critical: true, Value: []byte("u:alice")},
		"NonCritical":    {Type: control.OIDProxiedAuthz, Critical: false, Value: []byte("u:alice")},
		"AbsentValue":    {Type: control.OIDProxiedAuthz, Critical: true},
		"InvalidAuthzID": {Type: control.OIDProxiedAuthz, Critical: true, Value: []byte("missing-prefix")},
	}
	for name, ctrl := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ctrl.Unmarshal[control.ProxiedAuthz](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}
