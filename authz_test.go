package ldap_test

import (
	"testing"

	"codello.dev/ldap"
)

func TestAuthzID_Constructors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		got  ldap.AuthzID
		want ldap.AuthzID
	}{
		"DN":        {ldap.DNAuthzID("uid=alice,dc=example,dc=com"), "dn:uid=alice,dc=example,dc=com"},
		"EmptyDN":   {ldap.DNAuthzID(""), "dn:"},
		"User":      {ldap.UserAuthzID("alice"), "u:alice"},
		"EmptyUser": {ldap.UserAuthzID(""), "u:"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.got != tc.want {
				t.Errorf("got %q, want %q", tc.got, tc.want)
			}
		})
	}
}

func TestAuthzID_IsAnonymous(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id   ldap.AuthzID
		want bool
	}{
		"Empty":      {"", true},
		"EmptyDN":    {"dn:", false},
		"DN":         {"dn:cn=alice", false},
		"User":       {"u:alice", false},
		"WithoutSep": {"alice", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.id.IsAnonymous(); got != tc.want {
				t.Errorf("AuthzID(%q).IsAnonymous() = %t, want %t", tc.id, got, tc.want)
			}
		})
	}
}

func TestAuthzID_IsValid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id   ldap.AuthzID
		want bool
	}{
		"Anonymous":    {"", true},
		"EmptyDN":      {"dn:", true},
		"DN":           {"dn:cn=alice", true},
		"UpperDN":      {"DN:cn=bob", true},
		"User":         {"u:alice", true},
		"CustomPrefix": {"X-Custom1:val:ue", true},
		"NoColon":      {"no-colon", false},
		"EmptyPrefix":  {":empty", false},
		"DigitPrefix":  {"1bad:val", false},
		"SpacePrefix":  {"bad space:val", false},
		"NonASCII":     {"\u212a:kelvin", false},
		"InvalidUTF8":  {"u:\xff", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.id.IsValid(); got != tc.want {
				t.Errorf("AuthzID(%q).IsValid() = %t, want %t", tc.id, got, tc.want)
			}
		})
	}
}

func TestAuthzID_Split(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id         ldap.AuthzID
		wantPrefix string
		wantValue  string
	}{
		"Empty":      {"", "", ""},
		"NoColon":    {"no-colon", "", ""},
		"EmptyDN":    {"dn:", "dn", ""},
		"LowerDN":    {"dn:cn=alice", "dn", "cn=alice"},
		"UpperDN":    {"DN:cn=bob", "dn", "cn=bob"},
		"ExtraColon": {"X-Custom1:val:ue", "x-custom1", "val:ue"},
		"EmptyPref":  {":val", "", "val"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, v := tc.id.Split()
			if p != tc.wantPrefix || v != tc.wantValue {
				t.Errorf("AuthzID(%q).Split() = (%q, %q), want (%q, %q)", tc.id, p, v, tc.wantPrefix, tc.wantValue)
			}
		})
	}
}

func TestAuthzID_Accessors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id       ldap.AuthzID
		wantDN   ldap.DN
		wantIsDN bool
		wantUser string
		wantIsU  bool
	}{
		"Anonymous": {"", "", false, "", false},
		"NoColon":   {"alice", "", false, "", false},
		"DN":        {"dn:uid=alice,dc=example,dc=com", "uid=alice,dc=example,dc=com", true, "", false},
		"EmptyDN":   {"dn:", "", true, "", false},
		"UpperDN":   {"DN:cn=bob", "cn=bob", true, "", false},
		"User":      {"u:alice", "", false, "alice", true},
		"UpperUser": {"U:bob", "", false, "bob", true},
		"Custom":    {"x-custom:val", "", false, "", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if dn, ok := tc.id.DN(); ok != tc.wantIsDN || dn != tc.wantDN {
				t.Errorf("AuthzID(%q).DN() = (%q, %t), want (%q, %t)", tc.id, dn, ok, tc.wantDN, tc.wantIsDN)
			}
			if u, ok := tc.id.Username(); ok != tc.wantIsU || u != tc.wantUser {
				t.Errorf("AuthzID(%q).Username() = (%q, %t), want (%q, %t)", tc.id, u, ok, tc.wantUser, tc.wantIsU)
			}
		})
	}
}
