package ldap_test

import (
	"testing"

	"codello.dev/ldap"
)

func TestParseAuthzID(t *testing.T) {
	t.Parallel()

	custom, err := ldap.ParseAuthzID("x-custom1:val:ue")
	if err != nil {
		t.Fatalf("ParseAuthzID(custom) error = %v", err)
	}

	valid := map[string]struct {
		in   string
		want ldap.AuthzID
	}{
		"Anonymous":              {"", ldap.AuthzID{}},
		"EmptyDN":                {"dn:", ldap.AuthzID{}},
		"UpperEmptyDN":           {"DN:", ldap.AuthzID{}},
		"DN":                     {"dn:cn=alice", ldap.DNAuthzID(ldap.MustParseDN("cn=alice"))},
		"UpperDN":                {"DN:cn=bob", ldap.DNAuthzID(ldap.MustParseDN("cn=bob"))},
		"User":                   {"u:alice", ldap.UserAuthzID("alice")},
		"UpperUser":              {"U:bob", ldap.UserAuthzID("bob")},
		"EmptyUser":              {"u:", ldap.UserAuthzID("")},
		"CustomPrefixNormalized": {"X-Custom1:val:ue", custom},
	}
	for name, tc := range valid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ldap.ParseAuthzID(tc.in)
			if err != nil {
				t.Fatalf("ParseAuthzID(%q) error = %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("ParseAuthzID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	invalid := map[string]string{
		"NoColon":     "no-colon",
		"EmptyPrefix": ":empty",
		"DigitPrefix": "1bad:val",
		"SpacePrefix": "bad space:val",
		"NonASCII":    "\u212a:kelvin",
		"InvalidUTF8": "u:\xff",
		"InvalidDN":   "dn:not-a-dn",
		"UpperBadDN":  "DN:cn=a,",
	}
	for name, in := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := ldap.ParseAuthzID(in); err == nil {
				t.Errorf("ParseAuthzID(%q) = %q, want error", in, got)
			}
		})
	}
}

func TestAuthzID(t *testing.T) {
	t.Parallel()

	custom, err := ldap.ParseAuthzID("X-Custom1:val:ue")
	if err != nil {
		t.Fatalf("ParseAuthzID(custom) error = %v", err)
	}

	tests := map[string]struct {
		id         ldap.AuthzID
		wantStr    string
		wantAnon   bool
		wantPrefix string
		wantValue  string
		wantDN     ldap.DN
		wantIsDN   bool
		wantUser   string
		wantIsUser bool
	}{
		"Zero": {
			id:       ldap.AuthzID{},
			wantAnon: true,
		},
		"EmptyDN": {
			id:       ldap.DNAuthzID(nil),
			wantAnon: true,
		},
		"DN": {
			id:         ldap.DNAuthzID(ldap.MustParseDN("uid=alice,dc=example,dc=com")),
			wantStr:    "dn:uid=alice,dc=example,dc=com",
			wantPrefix: ldap.AuthzPrefixDN,
			wantValue:  "uid=alice,dc=example,dc=com",
			wantDN:     ldap.MustParseDN("uid=alice,dc=example,dc=com"),
			wantIsDN:   true,
		},
		"User": {
			id:         ldap.UserAuthzID("alice"),
			wantStr:    "u:alice",
			wantPrefix: ldap.AuthzPrefixUser,
			wantValue:  "alice",
			wantUser:   "alice",
			wantIsUser: true,
		},
		"EmptyUser": {
			id:         ldap.UserAuthzID(""),
			wantStr:    "u:",
			wantPrefix: ldap.AuthzPrefixUser,
			wantIsUser: true,
		},
		"Custom": {
			id:         custom,
			wantStr:    "x-custom1:val:ue",
			wantPrefix: "x-custom1",
			wantValue:  "val:ue",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.id.String(); got != tc.wantStr {
				t.Errorf("String() = %q, want %q", got, tc.wantStr)
			}
			if got := tc.id.IsAnonymous(); got != tc.wantAnon {
				t.Errorf("IsAnonymous() = %t, want %t", got, tc.wantAnon)
			}
			if p, v := tc.id.Split(); p != tc.wantPrefix || v != tc.wantValue {
				t.Errorf("Split() = (%q, %q), want (%q, %q)", p, v, tc.wantPrefix, tc.wantValue)
			}
			if dn, ok := tc.id.DN(); ok != tc.wantIsDN || !dn.Equal(tc.wantDN) {
				t.Errorf("DN() = (%v, %t), want (%v, %t)", dn, ok, tc.wantDN, tc.wantIsDN)
			}
			if u, ok := tc.id.Username(); ok != tc.wantIsUser || u != tc.wantUser {
				t.Errorf("Username() = (%q, %t), want (%q, %t)", u, ok, tc.wantUser, tc.wantIsUser)
			}
		})
	}
}

func TestAuthzID_Text(t *testing.T) {
	t.Parallel()

	want := ldap.UserAuthzID("alice")
	if got, err := want.MarshalText(); err != nil || string(got) != "u:alice" {
		t.Errorf("MarshalText() = (%q, %v), want u:alice", got, err)
	}
	if got, err := want.AppendText([]byte("pre:")); err != nil || string(got) != "pre:u:alice" {
		t.Errorf("AppendText() = (%q, %v), want pre:u:alice", got, err)
	}
	var got ldap.AuthzID
	if err := got.UnmarshalText([]byte("u:alice")); err != nil || got != want {
		t.Errorf("UnmarshalText() = (%q, %v), want %q", got, err, want)
	}
}
