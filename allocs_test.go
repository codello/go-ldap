//go:build !race

package ldap_test

import (
	"testing"

	"codello.dev/ldap"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("coverage instrumentation changes allocations")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	t.Run("Conn/WriteMessage", func(t *testing.T) {
		conn := ldap.NewConn(&benchConn{})
		for name, tc := range messageWireTests {
			t.Run(name, func(t *testing.T) {
				assertZeroAllocs(t, func() {
					if err := conn.WriteMessage(tc.msg); err != nil {
						t.Fatal(err)
					}
				})
			})
		}
	})

	t.Run("DN", func(t *testing.T) {
		validInputs := []string{
			"",
			"uid=alice,ou=users,dc=example,dc=com",
			`CN=James \"Jim\" Smith\, III+2.5.4.3=#04024869,O=Ümlaut,DC=com`,
		}
		invalidInputs := []string{
			"cn",
			"=alice",
			"cn=alice,",
			"cn=alice ",
			"cn= alice",
			"cn=a;b",
			`cn=\z`,
			"cn=a\\",
			"cn=#",
			"cn=#04a",
			"cn=#04zz",
			"cn=\xff",
			"1cn=alice",
		}

		t.Run("ValidDN/Valid", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				for _, s := range validInputs {
					if !ldap.ValidDN(s) {
						t.Fatalf("ValidDN(%q) = false", s)
					}
				}
			})
		})

		t.Run("ValidDN/Invalid", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				for _, s := range invalidInputs {
					if ldap.ValidDN(s) {
						t.Fatalf("ValidDN(%q) = true", s)
					}
				}
			})
		})

		t.Run("ValidRDN", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				if !ldap.ValidRDN(`OU=Sales+CN=J. Smith\, Jr.`) {
					t.Fatal("ValidRDN valid = false")
				}
				if ldap.ValidRDN("") || ldap.ValidRDN("cn=a,dc=com") || ldap.ValidRDN(`cn=\z`) {
					t.Fatal("ValidRDN invalid = true")
				}
			})
		})

		dnA := ldap.MustParseDN("ou=Sales+cn=Alice+uid=1,ou=users,dc=example,dc=com")
		dnB := ldap.MustParseDN("UID=1+CN=Alice+OU=Sales,OU=users,DC=example,DC=com")
		base := ldap.MustParseDN("OU=users,DC=example,DC=com")

		t.Run("Equal", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				if !dnA.Equal(dnB) {
					t.Fatal("Equal = false")
				}
				if !dnA.EqualFunc(dnB, ldap.AttributeTypeAndValue.EqualFold) {
					t.Fatal("EqualFunc = false")
				}
			})
		})

		t.Run("HasSuffixAndCutSuffix", func(t *testing.T) {
			assertZeroAllocs(t, func() {
				if !dnA.HasSuffix(base) {
					t.Fatal("HasSuffix = false")
				}
				if _, ok := dnA.CutSuffix(base); !ok {
					t.Fatal("CutSuffix = false")
				}
				if _, ok := dnA.Parent(); !ok {
					t.Fatal("Parent = false")
				}
			})
		})

		t.Run("AppendText", func(t *testing.T) {
			dn := ldap.MustParseDN(`CN=James \"Jim\" Smith\, III+2.5.4.3=#04024869,O=Ümlaut,DC=com`)
			buf := make([]byte, 0, 128)
			assertZeroAllocs(t, func() {
				var err error
				if buf, err = dn.AppendText(buf[:0]); err != nil {
					t.Fatal(err)
				}
				if buf, err = dn[0].AppendText(buf[:0]); err != nil {
					t.Fatal(err)
				}
			})
		})
	})
}
