//go:build !race

package ldap_test

import (
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	if testing.CoverMode() != "" {
		t.Skip("allocation assertions skipped with coverage enabled")
	}
	if n := testing.AllocsPerRun(100, f); n != 0 {
		t.Errorf("allocs = %v, want 0", n)
	}
}

//nolint:paralleltest // testing.AllocsPerRun measures global heap allocations and cannot run in parallel.
func TestAllocs(t *testing.T) {
	t.Run("Conn/WriteMessage", func(t *testing.T) {
		newSuperior := "ou=archive,dc=example,dc=com"
		messages := []struct {
			name string
			msg  ldap.Message
		}{
			{
				name: "BindRequestSimple",
				msg: ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{
						Version:        3,
						Name:           "uid=alice,dc=example,dc=com",
						Authentication: &ldap.SimpleAuth{Password: []byte("secret")},
					},
				},
			},
			{
				name: "BindRequestSASL",
				msg: ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{
						Version: 3,
						Authentication: &ldap.SASLCredentials{
							Mechanism:   "EXTERNAL",
							Credentials: []byte("creds"),
						},
					},
				},
			},
			{
				name: "BindResponse",
				msg: ldap.Message{
					ID: 1,
					Op: &ldap.BindResponse{
						Code:            ldap.ResultSuccess,
						ServerSASLCreds: []byte("challenge"),
					},
				},
			},
			{
				name: "UnbindRequest",
				msg:  ldap.Message{ID: 2, Op: &ldap.UnbindRequest{}},
			},
			{
				name: "SearchRequest",
				msg: ldap.Message{
					ID: 3,
					Op: &ldap.SearchRequest{
						BaseObject:   "ou=users,dc=example,dc=com",
						Scope:        ldap.ScopeWholeSubtree,
						DerefAliases: ldap.DerefNever,
						Filter: &filter.And{
							&filter.Equal{Attribute: "objectClass", Value: []byte("person")},
							&filter.Or{
								&filter.Present{Attribute: "mail"},
								&filter.Not{Filter: &filter.GreaterOrEqual{Attribute: "uidNumber", Value: []byte("1000")}},
								&filter.LessOrEqual{Attribute: "uidNumber", Value: []byte("2000")},
								&filter.ApproxMatch{Attribute: "cn", Value: []byte("alice")},
								&filter.ExtensibleMatch{Attribute: "cn", MatchingRule: "2.5.13.5", Value: []byte("alice"), DNAttributes: true},
							},
						},
						Attributes: []string{"uid", "cn"},
					},
				},
			},
			{
				name: "SearchResultEntry",
				msg: ldap.Message{
					ID: 3,
					Op: &ldap.SearchResultEntry{
						ObjectName: "uid=alice,ou=users,dc=example,dc=com",
						Attributes: []ldap.PartialAttribute{
							{Type: "objectClass", Values: [][]byte{[]byte("top"), []byte("person")}},
							{Type: "cn", Values: [][]byte{[]byte("Alice")}},
						},
					},
				},
			},
			{
				name: "SearchResultReference",
				msg: ldap.Message{
					ID: 3,
					Op: &ldap.SearchResultReference{
						URIs: []ldap.URI{"ldap://other.example.com/dc=example,dc=com"},
					},
				},
			},
			{
				name: "SearchResultDone",
				msg: ldap.Message{
					ID: 3,
					Op: &ldap.SearchResultDone{
						Code:              ldap.ResultSuccess,
						MatchedDN:         "dc=example,dc=com",
						DiagnosticMessage: "ok",
					},
					Controls: []ldap.Control{
						{Type: "1.2.840.113556.1.4.319", Criticality: true, Value: []byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00}},
					},
				},
			},
			{
				name: "ModifyRequest",
				msg: ldap.Message{
					ID: 4,
					Op: &ldap.ModifyRequest{
						Object: "uid=alice,dc=example,dc=com",
						Changes: []ldap.ModifyChange{
							{
								Operation:    ldap.ModifyReplace,
								Modification: ldap.PartialAttribute{Type: "cn", Values: [][]byte{[]byte("Alice B.")}},
							},
						},
					},
				},
			},
			{
				name: "AddRequest",
				msg: ldap.Message{
					ID: 5,
					Op: &ldap.AddRequest{
						Entry: "uid=bob,dc=example,dc=com",
						Attributes: []ldap.Attribute{
							{Type: "cn", Values: [][]byte{[]byte("Bob")}},
						},
					},
				},
			},
			{
				name: "DelRequest",
				msg:  ldap.Message{ID: 6, Op: &ldap.DelRequest{Entry: "uid=bob,dc=example,dc=com"}},
			},
			{
				name: "ModifyDNRequest",
				msg: ldap.Message{
					ID: 7,
					Op: &ldap.ModifyDNRequest{
						Entry:        "uid=alice,ou=users,dc=example,dc=com",
						NewRDN:       "uid=alice2",
						DeleteOldRDN: true,
						NewSuperior:  &newSuperior,
					},
				},
			},
			{
				name: "CompareRequest",
				msg: ldap.Message{
					ID: 8,
					Op: &ldap.CompareRequest{
						Entry: "uid=alice,dc=example,dc=com",
						AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("Alice")},
					},
				},
			},
			{
				name: "AbandonRequest",
				msg:  ldap.Message{ID: 9, Op: &ldap.AbandonRequest{MessageID: 3}},
			},
			{
				name: "ExtendedRequest",
				msg: ldap.Message{
					ID: 10,
					Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
				},
			},
			{
				name: "ExtendedResponse",
				msg: ldap.Message{
					ID: 10,
					Op: &ldap.ExtendedResponse{
						Code:  ldap.ResultSuccess,
						Name:  ldap.OIDStartTLS,
						Value: []byte("ok"),
					},
				},
			},
			{
				name: "IntermediateResponse",
				msg: ldap.Message{
					ID: 10,
					Op: &ldap.IntermediateResponse{
						Name:  "1.3.6.1.4.1.4203.1.9.1.4",
						Value: []byte("sync"),
					},
				},
			},
		}

		conn := ldap.NewConn(&benchConn{})
		for _, tc := range messages {
			t.Run(tc.name, func(t *testing.T) {
				// Warm up binding cache and encodeState pool.
				if err := conn.WriteMessage(tc.msg); err != nil {
					t.Fatal(err)
				}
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
