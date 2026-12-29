package ldap_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func ExampleParseDN() {
	dn, err := ldap.ParseDN(`CN=James \"Jim\" Smith\, III,DC=example,DC=net`)
	if err != nil {
		panic(err)
	}
	fmt.Println("leaf:", dn[0][0].Type, "=", dn[0][0].Value)
	fmt.Println("formatted:", dn.String())
	// Output:
	// leaf: CN = James "Jim" Smith, III
	// formatted: CN=James \"Jim\" Smith\, III,DC=example,DC=net
}

func ExampleDN_CutSuffix() {
	dn := ldap.MustParseDN("uid=alice,ou=users,dc=example,dc=com")
	base := ldap.MustParseDN("OU=users,DC=example,DC=com")

	if rel, ok := dn.CutSuffix(base); ok {
		fmt.Println("relative:", rel)
	}
	// Output:
	// relative: uid=alice
}

func ExampleParseAuthzID() {
	id, err := ldap.ParseAuthzID("DN:uid=alice,dc=example,dc=com")
	if err != nil {
		panic(err)
	}
	dn, ok := id.DN()
	fmt.Printf("wire=%q isDN=%t leaf=%s\n", id, ok, dn[0])
	// Output:
	// wire="dn:uid=alice,dc=example,dc=com" isDN=true leaf=uid=alice
}

func ExampleErrorf() {
	err := ldap.Errorf(ldap.ResultNoSuchObject, "entry %q not found", "cn=alice,dc=example,dc=com")
	fmt.Println(err)
	// Output:
	// ldap: noSuchObject (32): entry "cn=alice,dc=example,dc=com" not found
}

func ExampleClient() { //nolint:testableexamples // Demonstrates dialing an external LDAP server.
	ctx := context.Background()

	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", "ldap.example.com:389")
	if err != nil {
		panic(err)
	}
	sess, err := ldap.NewClientSession(ctx, conn, nil)
	if err != nil {
		panic(err)
	}
	defer sess.Close()

	if err := sess.StartTLS(ctx, &tls.Config{ServerName: "ldap.example.com"}); err != nil {
		panic(err)
	}
	if err := sess.SimpleBind(ctx, "cn=app,dc=example,dc=com", []byte("secret")); err != nil {
		panic(err)
	}

	client := &ldap.Client{Transport: sess}
	for entry, err := range client.Search(ctx, &ldap.SearchRequest{
		BaseObject: "ou=users,dc=example,dc=com",
		Scope:      ldap.ScopeWholeSubtree,
		Filter:     &filter.Equal{Attribute: "uid", Value: []byte("alice")},
		Attributes: []string{"cn", "mail"},
	}).Entries() {
		if err != nil {
			panic(err)
		}
		fmt.Println(entry.ObjectName)
	}
}
