package ldap_test

import (
	"testing"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func benchMessages() []struct {
	name string
	msg  ldap.Message
} {
	return []struct {
		name string
		msg  ldap.Message
	}{
		{
			name: "SearchResultDone",
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchResultDone{
					Code: ldap.ResultSuccess,
				},
			},
		},
		{
			name: "SearchResultEntry",
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchResultEntry{
					ObjectName: "uid=alice,ou=users,dc=example,dc=com",
					Attributes: []ldap.PartialAttribute{
						{Type: "objectClass", Values: [][]byte{[]byte("top"), []byte("person"), []byte("inetOrgPerson")}},
						{Type: "uid", Values: [][]byte{[]byte("alice")}},
						{Type: "cn", Values: [][]byte{[]byte("Alice Example")}},
						{Type: "mail", Values: [][]byte{[]byte("alice@example.com")}},
					},
				},
			},
		},
		{
			name: "SearchRequest",
			msg: ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject:   "ou=users,dc=example,dc=com",
					Scope:        ldap.ScopeWholeSubtree,
					DerefAliases: ldap.DerefNever,
					Filter: &filter.And{
						&filter.Equal{Attribute: "objectClass", Value: []byte("inetOrgPerson")},
						&filter.Or{
							&filter.Equal{Attribute: "uid", Value: []byte("alice")},
							&filter.Present{Attribute: "mail"},
						},
					},
					Attributes: []string{"uid", "cn", "mail"},
				},
			},
		},
	}
}

func BenchmarkConn_WriteMessage(b *testing.B) {
	for _, tc := range benchMessages() {
		b.Run(tc.name, func(b *testing.B) {
			wire, err := ber.Marshal(tc.msg, ldap.EncodingOptions)
			if err != nil {
				b.Fatal(err)
			}
			conn := ldap.NewConn(&benchConn{})
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			for b.Loop() {
				if err := conn.WriteMessage(tc.msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkConn_ReadMessage(b *testing.B) {
	for _, tc := range benchMessages() {
		b.Run(tc.name, func(b *testing.B) {
			wire, err := ber.Marshal(tc.msg, ldap.EncodingOptions)
			if err != nil {
				b.Fatal(err)
			}
			bc := &benchConn{}
			conn := ldap.NewConn(bc)
			b.ReportAllocs()
			b.SetBytes(int64(len(wire)))
			for b.Loop() {
				bc.r.Reset(wire)
				if _, err := conn.ReadMessage(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
