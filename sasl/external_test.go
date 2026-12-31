package sasl_test

import (
	"bytes"
	"errors"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/sasl"
)

func TestExternal_RoundTrip(t *testing.T) {
	t.Parallel()

	dn, err := ldap.ParseDN("cn=alice,dc=example,dc=com")
	if err != nil {
		t.Fatalf("ParseDN() error = %v", err)
	}

	tests := map[string]struct {
		in      sasl.External
		wantRaw []byte
	}{
		"EmptyAuthzID": {
			in:      sasl.External{},
			wantRaw: []byte{},
		},
		"UserAuthzID": {
			in:      sasl.External{AuthzID: ldap.UserAuthzID("alice")},
			wantRaw: []byte("u:alice"),
		},
		"DNAuthzID": {
			in:      sasl.External{AuthzID: ldap.DNAuthzID(dn)},
			wantRaw: []byte("dn:cn=alice,dc=example,dc=com"),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			creds, err := tc.in.MarshalSASL()
			if err != nil {
				t.Fatalf("MarshalSASL() error = %v", err)
			}
			if creds.Mechanism != sasl.MechanismExternal {
				t.Fatalf("Mechanism = %q, want %q", creds.Mechanism, sasl.MechanismExternal)
			}
			if creds.Credentials == nil {
				t.Fatal("Credentials = nil, want non-nil slice")
			}
			if !bytes.Equal(creds.Credentials, tc.wantRaw) {
				t.Fatalf("Credentials = %q, want %q", creds.Credentials, tc.wantRaw)
			}

			var got sasl.External
			if err := got.UnmarshalSASL(creds); err != nil {
				t.Fatalf("UnmarshalSASL() error = %v", err)
			}
			if got != tc.in {
				t.Fatalf("UnmarshalSASL() = %+v, want %+v", got, tc.in)
			}
		})
	}
}

func TestExternal_UnmarshalAbsentCredentials(t *testing.T) {
	t.Parallel()

	got := sasl.External{AuthzID: ldap.UserAuthzID("stale")}
	if err := got.UnmarshalSASL(&ldap.SASLCredentials{Mechanism: sasl.MechanismExternal}); err != nil {
		t.Fatalf("UnmarshalSASL() error = %v", err)
	}
	if !got.AuthzID.IsAnonymous() {
		t.Fatalf("AuthzID = %q, want zero value", got.AuthzID)
	}
}

func TestExternal_MarshalErrors(t *testing.T) {
	t.Parallel()

	if _, err := (sasl.External{AuthzID: ldap.UserAuthzID("\xff")}).MarshalSASL(); err == nil {
		t.Error("MarshalSASL(invalid UTF-8) error = nil, want error")
	}
}

func TestExternal_UnmarshalErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		creds   *ldap.SASLCredentials
		wantErr error
	}{
		"NilCredentialsStruct": {creds: nil},
		"WrongMechanism": {
			creds:   &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte{}},
			wantErr: sasl.ErrUnexpectedMechanism,
		},
		"InvalidAuthzID": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismExternal, Credentials: []byte("invalid")},
		},
		"InvalidUTF8": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismExternal, Credentials: []byte("u:\xff")},
		},
		"ExplicitAnonymousDN": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismExternal, Credentials: []byte("dn:")},
		},
		"ExplicitAnonymousDNUpper": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismExternal, Credentials: []byte("DN:")},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got sasl.External
			err := got.UnmarshalSASL(tc.creds)
			if err == nil {
				t.Fatalf("UnmarshalSASL() error = nil, want error (got %+v)", got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("UnmarshalSASL() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
