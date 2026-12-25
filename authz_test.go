package ldap_test

import (
	"encoding"
	"fmt"
	"testing"

	"codello.dev/ldap"
)

var (
	_ fmt.Stringer             = ldap.AuthzID{}
	_ encoding.TextMarshaler   = ldap.AuthzID{}
	_ encoding.TextAppender    = ldap.AuthzID{}
	_ encoding.TextUnmarshaler = (*ldap.AuthzID)(nil)
)

func TestAuthzID_Constructors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		got  ldap.AuthzID
		want string
	}{
		"Zero":      {ldap.AuthzID{}, ""},
		"DN":        {ldap.DNAuthzID("uid=alice,dc=example,dc=com"), "dn:uid=alice,dc=example,dc=com"},
		"EmptyDN":   {ldap.DNAuthzID(""), ""},
		"User":      {ldap.UserAuthzID("alice"), "u:alice"},
		"EmptyUser": {ldap.UserAuthzID(""), "u:"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.got.String() != tc.want {
				t.Errorf("String() = %q, want %q", tc.got.String(), tc.want)
			}
		})
	}
}

func TestAuthzID_Parse(t *testing.T) {
	t.Parallel()

	valid := map[string]struct {
		in   string
		want string
	}{
		"Anonymous":    {"", ""},
		"EmptyDN":      {"dn:", ""},
		"UpperEmptyDN": {"DN:", ""},
		"DN":           {"dn:cn=alice", "dn:cn=alice"},
		"UpperDN":      {"DN:cn=bob", "dn:cn=bob"},
		"User":         {"u:alice", "u:alice"},
		"UpperUser":    {"U:bob", "u:bob"},
		"EmptyUser":    {"u:", "u:"},
		"CustomPrefix": {"X-Custom1:val:ue", "x-custom1:val:ue"},
	}
	for name, tc := range valid {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := ldap.ParseAuthzID(tc.in)
			if err != nil {
				t.Fatalf("ParseAuthzID(%q) unexpected error: %v", tc.in, err)
			}
			if got.String() != tc.want {
				t.Errorf("ParseAuthzID(%q).String() = %q, want %q", tc.in, got.String(), tc.want)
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

func TestAuthzID_Equality(t *testing.T) {
	t.Parallel()

	parsedDN, err := ldap.ParseAuthzID("DN:cn=alice")
	if err != nil {
		t.Fatalf("ParseAuthzID(DN) error: %v", err)
	}
	if parsedDN != ldap.DNAuthzID("cn=alice") {
		t.Errorf("%q != %q", parsedDN, ldap.DNAuthzID("cn=alice"))
	}

	parsedUser, err := ldap.ParseAuthzID("U:alice")
	if err != nil {
		t.Fatalf("ParseAuthzID(U) error: %v", err)
	}
	if parsedUser != ldap.UserAuthzID("alice") {
		t.Errorf("%q != %q", parsedUser, ldap.UserAuthzID("alice"))
	}

	parsedEmptyDN, err := ldap.ParseAuthzID("dn:")
	if err != nil {
		t.Fatalf("ParseAuthzID(dn:) error: %v", err)
	}
	if parsedEmptyDN != (ldap.AuthzID{}) {
		t.Errorf("%q != zero AuthzID", parsedEmptyDN)
	}
	if ldap.DNAuthzID("") != (ldap.AuthzID{}) {
		t.Errorf("DNAuthzID(\"\") = %q, want zero AuthzID", ldap.DNAuthzID(""))
	}
}

func TestAuthzID_IsAnonymous(t *testing.T) {
	t.Parallel()

	custom, err := ldap.ParseAuthzID("x-custom:val")
	if err != nil {
		t.Fatalf("ParseAuthzID error: %v", err)
	}

	tests := map[string]struct {
		id   ldap.AuthzID
		want bool
	}{
		"Zero":      {ldap.AuthzID{}, true},
		"EmptyDN":   {ldap.DNAuthzID(""), true},
		"DN":        {ldap.DNAuthzID("cn=alice"), false},
		"User":      {ldap.UserAuthzID("alice"), false},
		"EmptyUser": {ldap.UserAuthzID(""), false},
		"Custom":    {custom, false},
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

func TestAuthzID_Split(t *testing.T) {
	t.Parallel()

	mustParse := func(s string) ldap.AuthzID {
		t.Helper()
		id, err := ldap.ParseAuthzID(s)
		if err != nil {
			t.Fatalf("ParseAuthzID(%q) error: %v", s, err)
		}
		return id
	}

	tests := map[string]struct {
		id         ldap.AuthzID
		wantPrefix string
		wantValue  string
	}{
		"Anonymous":  {ldap.AuthzID{}, "", ""},
		"EmptyDN":    {mustParse("dn:"), "", ""},
		"LowerDN":    {mustParse("dn:cn=alice"), "dn", "cn=alice"},
		"UpperDN":    {mustParse("DN:cn=bob"), "dn", "cn=bob"},
		"EmptyUser":  {ldap.UserAuthzID(""), "u", ""},
		"ExtraColon": {mustParse("X-Custom1:val:ue"), "x-custom1", "val:ue"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p, v := tc.id.Split()
			if p != tc.wantPrefix || v != tc.wantValue {
				t.Errorf("AuthzID(%q).Split() = (%q, %q), want (%q, %q)",
					tc.id, p, v, tc.wantPrefix, tc.wantValue)
			}
		})
	}
}

func TestAuthzID_Accessors(t *testing.T) {
	t.Parallel()

	mustParse := func(s string) ldap.AuthzID {
		t.Helper()
		id, err := ldap.ParseAuthzID(s)
		if err != nil {
			t.Fatalf("ParseAuthzID(%q) error: %v", s, err)
		}
		return id
	}

	tests := map[string]struct {
		id       ldap.AuthzID
		wantDN   ldap.DN
		wantIsDN bool
		wantUser string
		wantIsU  bool
	}{
		"Anonymous": {ldap.AuthzID{}, "", false, "", false},
		"EmptyDN":   {ldap.DNAuthzID(""), "", false, "", false},
		"DN":        {ldap.DNAuthzID("uid=alice,dc=example,dc=com"), "uid=alice,dc=example,dc=com", true, "", false},
		"UpperDN":   {mustParse("DN:cn=bob"), "cn=bob", true, "", false},
		"User":      {ldap.UserAuthzID("alice"), "", false, "alice", true},
		"EmptyUser": {ldap.UserAuthzID(""), "", false, "", true},
		"UpperUser": {mustParse("U:bob"), "", false, "bob", true},
		"Custom":    {mustParse("x-custom:val"), "", false, "", false},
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

func TestAuthzID_TextMarshaling(t *testing.T) {
	t.Parallel()

	custom, err := ldap.ParseAuthzID("x-custom:val")
	if err != nil {
		t.Fatalf("ParseAuthzID error: %v", err)
	}

	roundTrips := []ldap.AuthzID{
		{},
		ldap.DNAuthzID("cn=alice"),
		ldap.UserAuthzID("alice"),
		custom,
	}
	for _, want := range roundTrips {
		data, err := want.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%q) error: %v", want, err)
		}
		if string(data) != want.String() {
			t.Errorf("MarshalText(%q) = %q, want %q", want, data, want.String())
		}

		appended, err := want.AppendText([]byte("pre:"))
		if err != nil {
			t.Fatalf("AppendText(%q) error: %v", want, err)
		}
		if string(appended) != "pre:"+want.String() {
			t.Errorf("AppendText(%q) = %q, want %q", want, appended, "pre:"+want.String())
		}

		var got ldap.AuthzID
		if err := got.UnmarshalText(data); err != nil {
			t.Fatalf("UnmarshalText(%q) error: %v", data, err)
		}
		if got != want {
			t.Errorf("UnmarshalText(%q) = %q, want %q", data, got, want)
		}
	}

	// UnmarshalText normalizes uppercase prefixes and preserves receiver on error.
	id := ldap.UserAuthzID("alice")
	if err := id.UnmarshalText([]byte("no-colon")); err == nil {
		t.Error("UnmarshalText(invalid) = nil, want error")
	}
	if id != ldap.UserAuthzID("alice") {
		t.Errorf("receiver mutated on failed UnmarshalText: got %q", id)
	}
	if err := id.UnmarshalText([]byte("DN:cn=bob")); err != nil {
		t.Fatalf("UnmarshalText(DN:cn=bob) error: %v", err)
	}
	if id != ldap.DNAuthzID("cn=bob") {
		t.Errorf("UnmarshalText(DN:cn=bob) = %q, want %q", id, ldap.DNAuthzID("cn=bob"))
	}
}
