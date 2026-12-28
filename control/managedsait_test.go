package control_test

import (
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestManageDsaIT(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		testControlRoundTrip(t, map[string]controlRoundTripCase[control.ManageDsaIT]{
			"NonCritical": {
				in:   control.ManageDsaIT{Critical: false},
				wire: ldap.Control{Type: control.OIDManageDsaIT},
			},
			"Critical": {
				in:   control.ManageDsaIT{Critical: true},
				wire: ldap.Control{Type: control.OIDManageDsaIT, Critical: true},
			},
		}, nil)
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testControlUnmarshalErrors[control.ManageDsaIT](t, map[string]ldap.Control{
			"WrongOID":             {Type: "1.2.3.4"},
			"EmptyValuePresent":    {Type: control.OIDManageDsaIT, Value: []byte{}},
			"NonEmptyValuePresent": {Type: control.OIDManageDsaIT, Value: []byte("x")},
		})
	})
}
