package sasl_test

import (
	"bytes"
	"errors"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/sasl"
)

func TestPlain_RoundTrip(t *testing.T) {
	t.Parallel()

	dn, err := ldap.ParseDN("cn=alice,dc=example,dc=com")
	if err != nil {
		t.Fatalf("ParseDN() error = %v", err)
	}

	tests := map[string]struct {
		in      sasl.Plain
		wantRaw []byte
	}{
		"WithoutAuthzID": {
			in:      sasl.Plain{AuthcID: "alice", Password: []byte("secret")},
			wantRaw: []byte("\x00alice\x00secret"),
		},
		"WithUserAuthzID": {
			in: sasl.Plain{
				AuthzID:  ldap.UserAuthzID("bob"),
				AuthcID:  "admin",
				Password: []byte("s3cr3t"),
			},
			wantRaw: []byte("u:bob\x00admin\x00s3cr3t"),
		},
		"WithDNAuthzID": {
			in: sasl.Plain{
				AuthzID:  ldap.DNAuthzID(dn),
				AuthcID:  "admin",
				Password: []byte("pässwörd"),
			},
			wantRaw: []byte("dn:cn=alice,dc=example,dc=com\x00admin\x00pässwörd"),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			creds, err := tc.in.MarshalSASL()
			if err != nil {
				t.Fatalf("MarshalSASL() error = %v", err)
			}
			if creds.Mechanism != sasl.MechanismPlain {
				t.Fatalf("Mechanism = %q, want %q", creds.Mechanism, sasl.MechanismPlain)
			}
			if !bytes.Equal(creds.Credentials, tc.wantRaw) {
				t.Fatalf("Credentials = %q, want %q", creds.Credentials, tc.wantRaw)
			}

			var got sasl.Plain
			if err := got.UnmarshalSASL(creds); err != nil {
				t.Fatalf("UnmarshalSASL() error = %v", err)
			}
			if got.AuthzID != tc.in.AuthzID || got.AuthcID != tc.in.AuthcID || !bytes.Equal(got.Password, tc.in.Password) {
				t.Fatalf("UnmarshalSASL() = %+v, want %+v", got, tc.in)
			}
		})
	}
}

func TestPlain_MarshalErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]sasl.Plain{
		"EmptyAuthcID":     {Password: []byte("pw")},
		"EmptyPassword":    {AuthcID: "alice"},
		"NULInAuthzID":     {AuthzID: ldap.UserAuthzID("a\x00b"), AuthcID: "alice", Password: []byte("pw")},
		"NULInAuthcID":     {AuthcID: "ali\x00ce", Password: []byte("pw")},
		"NULInPassword":    {AuthcID: "alice", Password: []byte("p\x00w")},
		"InvalidUTF8Authz": {AuthzID: ldap.UserAuthzID("\xff"), AuthcID: "alice", Password: []byte("pw")},
		"InvalidUTF8Authc": {AuthcID: "\xff", Password: []byte("pw")},
		"InvalidUTF8Pass":  {AuthcID: "alice", Password: []byte{0xff}},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := tc.MarshalSASL(); err == nil {
				t.Errorf("MarshalSASL(%+v) error = nil, want error", tc)
			}
		})
	}
}

func TestPlain_UnmarshalErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		creds   *ldap.SASLCredentials
		wantErr error
	}{
		"NilCredentialsStruct": {creds: nil},
		"WrongMechanism": {
			creds:   &ldap.SASLCredentials{Mechanism: sasl.MechanismExternal, Credentials: []byte("\x00a\x00b")},
			wantErr: sasl.ErrUnexpectedMechanism,
		},
		"MissingCredentials": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: nil},
		},
		"EmptyCredentials": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte{}},
		},
		"OnlyOneNUL": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("alice\x00pw")},
		},
		"ExtraNULInPassword": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("\x00alice\x00p\x00w")},
		},
		"EmptyAuthcID": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("\x00\x00pw")},
		},
		"EmptyPassword": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("\x00alice\x00")},
		},
		"InvalidAuthzID": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("no-prefix\x00alice\x00pw")},
		},
		"ExplicitAnonymousDN": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("dn:\x00alice\x00pw")},
		},
		"ExplicitAnonymousDNUpper": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("DN:\x00alice\x00pw")},
		},
		"InvalidUTF8AuthcID": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("\x00\xff\x00pw")},
		},
		"InvalidUTF8Password": {
			creds: &ldap.SASLCredentials{Mechanism: sasl.MechanismPlain, Credentials: []byte("\x00alice\x00\xff")},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got sasl.Plain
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
