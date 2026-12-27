package ldap_test

import (
	"fmt"

	"codello.dev/ldap"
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
