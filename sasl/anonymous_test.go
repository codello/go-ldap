package sasl_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/sasl"
)

func TestAnonymous_RoundTrip(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		in      sasl.Anonymous
		wantRaw []byte
	}{
		"EmptyTrace": {
			in:      sasl.Anonymous{},
			wantRaw: []byte{},
		},
		"Token": {
			in:      sasl.Anonymous{Trace: "guest-session-42"},
			wantRaw: []byte("guest-session-42"),
		},
		"MaxLengthUTF8Token": {
			// 255 multi-byte runes (> 255 bytes, valid per RFC 4505 section 2).
			in:      sasl.Anonymous{Trace: strings.Repeat("ä", 255)},
			wantRaw: []byte(strings.Repeat("ä", 255)),
		},
		"EmailOver255Chars": {
			// Email form (contains '@') has no 255-character token limit.
			in:      sasl.Anonymous{Trace: strings.Repeat("a", 260) + "@example.com"},
			wantRaw: []byte(strings.Repeat("a", 260) + "@example.com"),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			creds, err := tc.in.MarshalSASL()
			if err != nil {
				t.Fatalf("MarshalSASL() error = %v", err)
			}
			if creds.Mechanism != sasl.MechanismAnonymous {
				t.Fatalf("Mechanism = %q, want %q", creds.Mechanism, sasl.MechanismAnonymous)
			}
			if creds.Credentials == nil {
				t.Fatal("Credentials = nil, want non-nil slice")
			}
			if !bytes.Equal(creds.Credentials, tc.wantRaw) {
				t.Fatalf("Credentials = %q, want %q", creds.Credentials, tc.wantRaw)
			}

			var got sasl.Anonymous
			if err := got.UnmarshalSASL(creds); err != nil {
				t.Fatalf("UnmarshalSASL() error = %v", err)
			}
			if got != tc.in {
				t.Fatalf("UnmarshalSASL() = %+v, want %+v", got, tc.in)
			}
		})
	}
}

func TestAnonymous_UnmarshalAbsentCredentials(t *testing.T) {
	t.Parallel()

	got := sasl.Anonymous{Trace: "stale"}
	if err := got.UnmarshalSASL(&ldap.SASLCredentials{Mechanism: sasl.MechanismAnonymous}); err != nil {
		t.Fatalf("UnmarshalSASL() error = %v", err)
	}
	if got.Trace != "" {
		t.Fatalf("Trace = %q, want empty", got.Trace)
	}
}

func TestAnonymous_ValidationErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"InvalidUTF8":          "\xff",
		"TokenTooLong":         strings.Repeat("a", 256),
		"ASCIIControlNUL":      "ab\x00cd",
		"ASCIIControlLF":       "ab\ncd",
		"ASCIIDEL":             "ab\x7fcd",
		"NonASCIIControlC1":    "ab\u0085cd",
		"ZeroWidthJoinerC22":   "ab\u200dcd",
		"PrivateUseC3":         "ab\ue000cd",
		"NonCharacterBMP_C4":   "ab\ufdd0cd",
		"NonCharacterPlane_C4": "ab\U0001fffecd",
		"ReplacementCharC6":    "ab\ufffdcd",
		"BidiOverrideC8":       "ab\u202ecd",
		"TaggingCharC9":        "ab\U000e0020cd",
	}

	for name, trace := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := (sasl.Anonymous{Trace: trace}).MarshalSASL(); err == nil {
				t.Errorf("MarshalSASL(%q) error = nil, want error", trace)
			}
			var got sasl.Anonymous
			if err := got.UnmarshalSASL(&ldap.SASLCredentials{
				Mechanism:   sasl.MechanismAnonymous,
				Credentials: []byte(trace),
			}); err == nil {
				t.Errorf("UnmarshalSASL(%q) error = nil, want error", trace)
			}
		})
	}
}

func TestAnonymous_UnmarshalErrors(t *testing.T) {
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
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got sasl.Anonymous
			err := got.UnmarshalSASL(tc.creds)
			if err == nil {
				t.Fatalf("UnmarshalSASL() error = nil, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("UnmarshalSASL() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
