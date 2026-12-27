package ldap_test

import (
	"errors"
	"testing"

	"codello.dev/ldap"
)

func TestOID_IsValid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		oid  ldap.OID
		want bool
	}{
		"StartTLS":     {"1.3.6.1.4.1.1466.20037", true},
		"TwoArcs":      {"1.2", true},
		"ZeroArcs":     {"0.0", true},
		"MiddleZero":   {"1.0.2", true},
		"LargeUUIDArc": {"2.25.329800735698586629295641978511506172918", true},
		"Empty":        {"", false},
		"SingleArc":    {"1", false},
		"LeadingZero":  {"01.2", false},
		"DoubleZero":   {"1.00", false},
		"LeadingDot":   {".1.2", false},
		"TrailingDot":  {"1.2.", false},
		"EmptyArc":     {"1..2", false},
		"NonDigit":     {"1.2a", false},
		"Whitespace":   {" 1.2", false},
		"Negative":     {"-1.2", false},
		"PlusSign":     {"+1.2", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.oid.IsValid(); got != tc.want {
				t.Errorf("OID(%q).IsValid() = %t, want %t", tc.oid, got, tc.want)
			}
		})
	}
}

func TestCheckCriticalControls(t *testing.T) {
	t.Parallel()

	const (
		oidA ldap.OID = "1.2.3.1"
		oidB ldap.OID = "1.2.3.2"
		oidC ldap.OID = "1.2.3.3"
	)

	tests := map[string]struct {
		controls  []ldap.Control
		supported []ldap.OID
		wantErr   bool
	}{
		"Empty": {
			wantErr: false,
		},
		"NonCriticalUnsupported": {
			controls: []ldap.Control{{Type: oidA, Critical: false}},
			wantErr:  false,
		},
		"CriticalSupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}, {Type: oidB, Critical: true}},
			supported: []ldap.OID{oidB, oidA},
			wantErr:   false,
		},
		"CriticalUnsupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}},
			supported: []ldap.OID{oidB},
			wantErr:   true,
		},
		"MixedSupportedAndUnsupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}, {Type: oidC, Critical: true}},
			supported: []ldap.OID{oidA, oidB},
			wantErr:   true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := ldap.CheckCriticalControls(tc.controls, tc.supported...)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("CheckCriticalControls() error = %v, want nil", err)
				}
				return
			}
			ldapErr, ok := errors.AsType[*ldap.Error](err)
			if !ok || ldapErr.Code != ldap.ResultUnavailableCriticalExtension {
				t.Fatalf("CheckCriticalControls() error = %v, want *ldap.Error with unavailableCriticalExtension", err)
			}
		})
	}
}
