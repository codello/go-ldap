package control_test

import (
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestProxiedAuthz(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		testControlRoundTrip(t, map[string]controlRoundTripCase[control.ProxiedAuthz]{
			"Anonymous": {
				in: control.ProxiedAuthz{},
				wire: ldap.Control{
					Type:     control.OIDProxiedAuthz,
					Critical: true,
					Value:    []byte{},
				},
			},
			"User": {
				in: control.ProxiedAuthz{AuthzID: ldap.UserAuthzID("alice")},
				wire: ldap.Control{
					Type:     control.OIDProxiedAuthz,
					Critical: true,
					Value:    []byte("u:alice"),
				},
			},
			"DN": {
				in: control.ProxiedAuthz{AuthzID: ldap.DNAuthzID(ldap.MustParseDN("uid=alice,dc=example,dc=com"))},
				wire: ldap.Control{
					Type:     control.OIDProxiedAuthz,
					Critical: true,
					Value:    []byte("dn:uid=alice,dc=example,dc=com"),
				},
			},
		}, nil)
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testControlUnmarshalErrors[control.ProxiedAuthz](t, map[string]ldap.Control{
			"WrongOID":         {Type: "1.2.3.4", Critical: true, Value: []byte("u:alice")},
			"NonCritical":      {Type: control.OIDProxiedAuthz, Critical: false, Value: []byte("u:alice")},
			"AbsentValue":      {Type: control.OIDProxiedAuthz, Critical: true},
			"InvalidAuthzID":   {Type: control.OIDProxiedAuthz, Critical: true, Value: []byte("missing-prefix")},
			"InvalidDNAuthzID": {Type: control.OIDProxiedAuthz, Critical: true, Value: []byte("dn:=bad")},
		})
	})
}
