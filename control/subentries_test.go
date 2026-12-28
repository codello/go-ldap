package control_test

import (
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
)

func TestSubentries(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()
		// Exact octets from RFC 3672, section 3.
		testControlRoundTrip(t, map[string]controlRoundTripCase[control.Subentries]{
			"True": {
				in: control.Subentries{Visible: true, Critical: true},
				wire: ldap.Control{
					Type:     control.OIDSubentries,
					Critical: true,
					Value:    []byte{0x01, 0x01, 0xff},
				},
			},
			"False": {
				in: control.Subentries{Visible: false, Critical: false},
				wire: ldap.Control{
					Type:  control.OIDSubentries,
					Value: []byte{0x01, 0x01, 0x00},
				},
			},
		}, nil)
	})

	t.Run("UnmarshalErrors", func(t *testing.T) {
		t.Parallel()
		testControlUnmarshalErrors[control.Subentries](t, map[string]ldap.Control{
			"WrongOID":      {Type: "1.2.3.4", Value: []byte{0x01, 0x01, 0xff}},
			"AbsentValue":   {Type: control.OIDSubentries},
			"EmptyValue":    {Type: control.OIDSubentries, Value: []byte{}},
			"WrongTag":      {Type: control.OIDSubentries, Value: []byte{0x02, 0x01, 0x01}},
			"TrailingBytes": {Type: control.OIDSubentries, Value: []byte{0x01, 0x01, 0xff, 0x00}},
		})
	})
}
