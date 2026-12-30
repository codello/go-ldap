# LDAP for Go

[![Go Reference](https://pkg.go.dev/badge/codello.dev/ldap.svg)](https://pkg.go.dev/codello.dev/ldap)
![Test Status](https://github.com/codello/go-ldap/actions/workflows/test.yml/badge.svg)

This module implements the Lightweight Directory Access Protocol (LDAP) version 3 ([RFC 4511]) in Go.
It provides a client, a server, and wire-level primitives built on [`codello.dev/asn1`].
The client and server APIs follow the patterns of `net/http`.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[`codello.dev/asn1`]: https://github.com/codello/go-asn1

## Packages

- `codello.dev/ldap` — wire types and `Conn`, `Client`/`Transport`, `Server`/`ServeMux`, StartTLS, Root DSE ([RFC 4512]), Distinguished Names ([RFC 4514]), and authorization identities ([RFC 4513]).
- `codello.dev/ldap/filter` — search filter types and string parsing/formatting ([RFC 4515]).
- `codello.dev/ldap/control` — Paged Results ([RFC 2696]), ManageDsaIT ([RFC 3296]), Subentries ([RFC 3672]), and Proxied Authorization v2 ([RFC 4370]).
- `codello.dev/ldap/ext` — Password Modify ([RFC 3062]), Cancel ([RFC 3909]), and Who Am I ([RFC 4532]).

[RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
[RFC 3062]: https://www.rfc-editor.org/rfc/rfc3062
[RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
[RFC 3672]: https://www.rfc-editor.org/rfc/rfc3672
[RFC 3909]: https://www.rfc-editor.org/rfc/rfc3909
[RFC 4370]: https://www.rfc-editor.org/rfc/rfc4370
[RFC 4512]: https://www.rfc-editor.org/rfc/rfc4512
[RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
[RFC 4514]: https://www.rfc-editor.org/rfc/rfc4514
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[RFC 4532]: https://www.rfc-editor.org/rfc/rfc4532

## Quick Start

### Client

Use `Transport` and `Client` to create a persistent connection to an LDAP server and run operations:

```go
package main

import (
	"context"
	"fmt"
	"log"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func main() {
	ctx := context.Background()

	tr := &ldap.Transport{
		URL:    "ldap://ldap.example.com",
		Dialer: &ldap.Dialer{StartTLS: true},
		OnConnect: func(ctx context.Context, s *ldap.ClientSession) error {
			return s.SimpleBind(ctx, "cn=app,dc=example,dc=com", []byte("secret"))
		},
	}
	defer tr.Close()

	client := &ldap.Client{Transport: tr}
	search, err := client.Search(ctx, &ldap.SearchRequest{
		BaseObject: "ou=users,dc=example,dc=com",
		Scope:      ldap.ScopeWholeSubtree,
		Filter:     &filter.Equal{Attribute: "uid", Value: []byte("alice")},
		Attributes: []string{"cn", "mail"},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer search.Close()

	for entry, err := range search.Entries() {
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(entry.ObjectName)
	}
}
```

### Server

Use `ServeMux` and `Server` to handle incoming LDAP requests:

```go
package main

import (
	"context"
	"log"

	"codello.dev/ldap"
)

func main() {
	var mux ldap.ServeMux
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, req *ldap.SearchRequest) error {
		return w.WriteEntry(&ldap.SearchResultEntry{
			ObjectName: "uid=alice,ou=users,dc=example,dc=com",
			Attributes: []ldap.PartialAttribute{
				{Type: "cn", Values: [][]byte{[]byte("Alice")}},
			},
		})
	})

	srv := &ldap.Server{
		Addr:    ":389",
		Handler: &mux,
	}
	log.Fatal(srv.ListenAndServe())
}
```

## Controls, Extensions, and Helpers

The root package provides building blocks and convenience functions for both clients and servers:

- Attach typed controls on client requests with `ldap.WithControls`,
  and read response controls with `ldap.ResponseControls` and `ldap.LookupControl`.
- Declare supported request controls on `ServeMux` handlers with `ldap.SupportedControls`
  so unsupported critical controls are rejected automatically.
- Serve Root DSE queries with `ldap.RootDSE` and `ldap.RootDSEHandler`.
- Parse, compare, and format Distinguished Names and authorization identities with `ldap.ParseDN` and `ldap.ParseAuthzID`.
- Send and handle extended operations with `Client.Extended` and `ServeMux.HandleExtended`.

See the [package documentation](https://pkg.go.dev/codello.dev/ldap) for full details.

## Contributing

If you encounter a bug or are missing a feature, please open an issue.

Pull requests are also welcome, for example to add support for additional controls or extended operations.
