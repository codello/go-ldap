# LDAP for Go

[![Go Reference](https://pkg.go.dev/badge/codello.dev/ldap.svg)](https://pkg.go.dev/codello.dev/ldap)
![Test Status](https://github.com/codello/go-ldap/actions/workflows/test.yml/badge.svg)

This module implements the Lightweight Directory Access Protocol (LDAP) version 3 ([RFC 4511]) in Go.
It provides a client, a server, and wire-level primitives built on [`codello.dev/asn1`].
The client and server APIs follow the patterns of `net/http`.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[`codello.dev/asn1`]: https://github.com/codello/go-asn1

## Features

### Core Protocol and Syntax

- **[RFC 4511]** — LDAPv3 Protocol (including StartTLS): Types [`ldap.Client`], [`ldap.Server`], [`ldap.Conn`]
- **[RFC 4513]** — Authentication and SASL bind support: Functions [`ldap.ServerSession.UpgradeAfterResponse`], [`ldap.ClientSession.BindAndUpgrade`]
- **[RFC 4514]** — Distinguished Names: Type [`ldap.DN`]
- **[RFC 4515]** — Search Filters: Package [`codello.dev/ldap/filter`]

### Controls

The [`codello.dev/ldap/control`] package provides common LDAP controls:

- **[RFC 2696]** — Simple Paged Results: [`control.PagedResults`]
- **[RFC 3296]** — ManageDsaIT: [`control.ManageDsaIT`]
- **[RFC 3672]** — Subentries: [`control.Subentries`]
- **[RFC 4370]** — Proxied Authorization v2: [`control.ProxiedAuthz`]
- Custom controls can be implemented by implementing the [`ldap.ControlMarshaler`] and [`ldap.ControlUnmarshaler`] interfaces
  or by using the generic [`ldap.Control`] type.

### Extended Operations

The [`codello.dev/ldap/ext`] package provides common LDAP extended operations:

- **[RFC 3062]** — Password Modify: [`ext.PasswordModifyRequest`]
- **[RFC 3909]** — Cancel: [`ext.CancelRequest`]
- **[RFC 4532]** — Who Am I: [`ext.WhoAmIRequest`]
- Custom extensions can be implemented by implementing the [`ldap.ExtendedMarshaler`] and [`ldap.ExtendedUnmarshaler`] interfaces
  or by using the generic [`ldap.ExtendedRequest`] type.

### SASL

The [`codello.dev/ldap/sasl`] package provides credential codecs for common SASL mechanisms:

- **[RFC 4422]** (Appendix A) — EXTERNAL: [`sasl.External`]
- **[RFC 4505]** — ANONYMOUS: [`sasl.Anonymous`]
- **[RFC 4616]** — PLAIN: [`sasl.Plain`]
- Other mechanisms (such as GSSAPI or SCRAM) can be driven directly using [`ldap.SASLCredentials`], [`ldap.ServerSession.SASLState`], [`ldap.ServerSession.UpgradeAfterResponse`], and [`ldap.ClientSession.BindAndUpgrade`].

See the [package documentation](https://pkg.go.dev/codello.dev/ldap) for full details.

[RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
[RFC 3062]: https://www.rfc-editor.org/rfc/rfc3062
[RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
[RFC 3672]: https://www.rfc-editor.org/rfc/rfc3672
[RFC 3909]: https://www.rfc-editor.org/rfc/rfc3909
[RFC 4370]: https://www.rfc-editor.org/rfc/rfc4370
[RFC 4422]: https://www.rfc-editor.org/rfc/rfc4422
[RFC 4505]: https://www.rfc-editor.org/rfc/rfc4505
[RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
[RFC 4514]: https://www.rfc-editor.org/rfc/rfc4514
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[RFC 4532]: https://www.rfc-editor.org/rfc/rfc4532
[RFC 4616]: https://www.rfc-editor.org/rfc/rfc4616
[`codello.dev/ldap/filter`]: https://pkg.go.dev/codello.dev/ldap/filter
[`codello.dev/ldap/control`]: https://pkg.go.dev/codello.dev/ldap/control
[`codello.dev/ldap/ext`]: https://pkg.go.dev/codello.dev/ldap/ext
[`codello.dev/ldap/sasl`]: https://pkg.go.dev/codello.dev/ldap/sasl
[`ldap.Client`]: https://pkg.go.dev/codello.dev/ldap#Client
[`ldap.Server`]: https://pkg.go.dev/codello.dev/ldap#Server
[`ldap.Conn`]: https://pkg.go.dev/codello.dev/ldap#Conn
[`ldap.AuthzID`]: https://pkg.go.dev/codello.dev/ldap#AuthzID
[`ldap.DN`]: https://pkg.go.dev/codello.dev/ldap#DN
[`ldap.Control`]: https://pkg.go.dev/codello.dev/ldap#Control
[`ldap.ControlMarshaler`]: https://pkg.go.dev/codello.dev/ldap#ControlMarshaler
[`ldap.ControlUnmarshaler`]: https://pkg.go.dev/codello.dev/ldap#ControlUnmarshaler
[`ldap.ExtendedMarshaler`]: https://pkg.go.dev/codello.dev/ldap#ExtendedMarshaler
[`ldap.ExtendedUnmarshaler`]: https://pkg.go.dev/codello.dev/ldap#ExtendedUnmarshaler
[`ldap.ExtendedRequest`]: https://pkg.go.dev/codello.dev/ldap#ExtendedRequest
[`ldap.SASLCredentials`]: https://pkg.go.dev/codello.dev/ldap#SASLCredentials
[`ldap.ServerSession.SASLState`]: https://pkg.go.dev/codello.dev/ldap#ServerSession.SASLState
[`ldap.ServerSession.UpgradeAfterResponse`]: https://pkg.go.dev/codello.dev/ldap#ServerSession.UpgradeAfterResponse
[`ldap.ClientSession.BindAndUpgrade`]: https://pkg.go.dev/codello.dev/ldap#ClientSession.BindAndUpgrade
[`control.PagedResults`]: https://pkg.go.dev/codello.dev/ldap/control#PagedResults
[`control.ManageDsaIT`]: https://pkg.go.dev/codello.dev/ldap/control#ManageDsaIT
[`control.Subentries`]: https://pkg.go.dev/codello.dev/ldap/control#Subentries
[`control.ProxiedAuthz`]: https://pkg.go.dev/codello.dev/ldap/control#ProxiedAuthz
[`ext.PasswordModifyRequest`]: https://pkg.go.dev/codello.dev/ldap/ext#PasswordModifyRequest
[`ext.CancelRequest`]: https://pkg.go.dev/codello.dev/ldap/ext#CancelRequest
[`ext.WhoAmIRequest`]: https://pkg.go.dev/codello.dev/ldap/ext#WhoAmIRequest
[`sasl.External`]: https://pkg.go.dev/codello.dev/ldap/sasl#External
[`sasl.Anonymous`]: https://pkg.go.dev/codello.dev/ldap/sasl#Anonymous
[`sasl.Plain`]: https://pkg.go.dev/codello.dev/ldap/sasl#Plain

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

## Contributing

If you encounter a bug or are missing a feature, please open an issue.

Pull requests are also welcome, for example to add support for additional controls or extended operations.

By submitting a pull request, you agree that your contributions are licensed under the [MIT License](LICENSE).
