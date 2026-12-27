package filter_test

import (
	"fmt"

	"codello.dev/ldap/filter"
)

func ExampleParse() {
	f, err := filter.Parse("(&(objectClass=person)(cn=Babs J*))")
	if err != nil {
		panic(err)
	}
	and := f.(*filter.And)
	fmt.Printf("terms=%d filter=%s\n", len(*and), f)
	// Output:
	// terms=2 filter=(&(objectClass=person)(cn=Babs J*))
}
