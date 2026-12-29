package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func newEchoMux(entries ...*ldap.SearchResultEntry) *ldap.ServeMux {
	var mux ldap.ServeMux
	mux.HandleSearch(func(_ context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		for _, e := range entries {
			if err := w.WriteEntry(e); err != nil {
				return err
			}
		}
		return nil
	})
	mux.HandleBind(func(ctx context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
		if req.Name != "" {
			dn, err := ldap.ParseDN(req.Name)
			if err != nil {
				return nil, ldap.Errorf(ldap.ResultInvalidDNSyntax, "%v", err)
			}
			ldap.SessionFromContext(ctx).SetAuthzID(ldap.DNAuthzID(dn))
		}
		return &ldap.BindResponse{}, nil
	})
	return &mux
}

func pipeDialer(ln *pipeListener, onDial func(network, addr string)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if onDial != nil {
			onDial(network, addr)
		}
		nc := ln.Dial()
		if nc == nil {
			return nil, net.ErrClosed
		}
		return nc, nil
	}
}

func TestDialer_URLParsing(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)

		cases := map[string]struct {
			rawURL      string
			wantNetwork string
			wantAddr    string
			wantTLS     bool
			wantSNI     string
		}{
			"ldap default port": {
				rawURL:      "ldap://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldap trailing slash": {
				rawURL:      "ldap://ldap.example.com/",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldap explicit port": {
				rawURL:      "ldap://ldap.example.com:1389",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:1389",
			},
			"ldap ipv6 default port": {
				rawURL:      "ldap://[::1]",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:389",
			},
			"ldap ipv6 explicit port": {
				rawURL:      "ldap://[::1]:1389",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:1389",
			},
			"ldap uppercase scheme": {
				rawURL:      "LDAP://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldaps default port": {
				rawURL:      "ldaps://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:636",
				wantTLS:     true,
				wantSNI:     "ldap.example.com",
			},
			"ldaps explicit port": {
				rawURL:      "ldaps://ldap.example.com:1636",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:1636",
				wantTLS:     true,
				wantSNI:     "ldap.example.com",
			},
			"ldaps ipv6": {
				rawURL:      "ldaps://[::1]",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:636",
				wantTLS:     true,
			},
			"ldapi triple slash": {
				rawURL:      "ldapi:///var/run/slapd/ldapi",
				wantNetwork: "unix",
				wantAddr:    "/var/run/slapd/ldapi",
			},
			"ldapi percent encoded": {
				rawURL:      "ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi",
				wantNetwork: "unix",
				wantAddr:    "/var/run/slapd/ldapi",
			},
			"ldapi uppercase scheme": {
				rawURL:      "LDAPI:///tmp/ldap.sock",
				wantNetwork: "unix",
				wantAddr:    "/tmp/ldap.sock",
			},
		}

		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var gotSNI string
				var srv *ldap.Server
				var ln *pipeListener
				if tc.wantTLS {
					baseTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
					tlsCfg := &tls.Config{
						Certificates: []tls.Certificate{cert},
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							gotSNI = hello.ServerName
							return baseTLS, nil
						},
					}
					srv = &ldap.Server{Handler: newEchoMux(), TLSConfig: tlsCfg}
					ln = newPipeListener()
					serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
				} else {
					srv = &ldap.Server{Handler: newEchoMux()}
					ln = startServer(t, srv)
				}

				var gotNetwork, gotAddr string
				tlsCfg := &tls.Config{InsecureSkipVerify: true}
				d := &ldap.Dialer{
					DialContext: pipeDialer(ln, func(network, addr string) {
						gotNetwork = network
						gotAddr = addr
					}),
					TLSConfig: tlsCfg,
				}
				sess, err := d.Dial(t.Context(), tc.rawURL)
				if err != nil {
					t.Fatalf("Dial(%q) error = %v", tc.rawURL, err)
				}
				defer sess.Close()

				if gotNetwork != tc.wantNetwork || gotAddr != tc.wantAddr {
					t.Errorf("DialContext(%q, %q), want (%q, %q)", gotNetwork, gotAddr, tc.wantNetwork, tc.wantAddr)
				}
				_, hasTLS := sess.TLSConnectionState()
				if hasTLS != tc.wantTLS {
					t.Errorf("TLSConnectionState() ok = %t, want %t", hasTLS, tc.wantTLS)
				}
				if tc.wantSNI != "" && gotSNI != tc.wantSNI {
					t.Errorf("TLS ServerName = %q, want %q", gotSNI, tc.wantSNI)
				}
				if tlsCfg.ServerName != "" {
					t.Errorf("caller TLSConfig.ServerName mutated to %q", tlsCfg.ServerName)
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		cases := map[string]string{
			"empty":               "",
			"missing scheme":      "ldap.example.com:389",
			"unsupported scheme":  "http://ldap.example.com",
			"missing host":        "ldap://",
			"non-empty path":      "ldap://ldap.example.com/dc=example,dc=com",
			"query":               "ldap://ldap.example.com?cn",
			"empty query":         "ldap://ldap.example.com?",
			"fragment":            "ldap://ldap.example.com#frag",
			"userinfo":            "ldap://user@ldap.example.com",
			"invalid port":        "ldap://ldap.example.com:abc",
			"ldapi empty":         "ldapi://",
			"ldapi query":         "ldapi:///tmp/s?q=1",
			"ldapi fragment":      "ldapi:///tmp/s#f",
			"ldapi host and path": "ldapi://localhost/tmp/s",
			"ldapi bad escape":    "ldapi://%ZZ",
		}

		for name, rawURL := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				called := false
				d := &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						called = true
						return nil, errors.New("unexpected dial")
					},
				}
				sess, err := d.Dial(t.Context(), rawURL)
				if err == nil {
					_ = sess.Close()
					t.Fatalf("Dial(%q) succeeded, want error", rawURL)
				}
				if called {
					t.Errorf("DialContext called for invalid URL %q", rawURL)
				}
			})
		}
	})
}

func TestDialer_StartTLS(t *testing.T) {
	t.Parallel()

	t.Run("required upgrade succeeds", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		baseTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
		var gotSNI string
		srv := &ldap.Server{
			Handler: newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					gotSNI = hello.ServerName
					return baseTLS, nil
				},
			},
		}
		ln := startServer(t, srv)

		tlsCfg := &tls.Config{InsecureSkipVerify: true}
		d := &ldap.Dialer{
			DialContext: pipeDialer(ln, nil),
			StartTLS:    true,
			TLSConfig:   tlsCfg,
		}
		sess, err := d.Dial(t.Context(), "ldap://dir.example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()

		if _, ok := sess.TLSConnectionState(); !ok {
			t.Fatal("TLSConnectionState() ok = false after StartTLS")
		}
		if gotSNI != "dir.example.com" {
			t.Errorf("TLS ServerName = %q, want %q", gotSNI, "dir.example.com")
		}
		if tlsCfg.ServerName != "" {
			t.Errorf("caller TLSConfig.ServerName mutated to %q", tlsCfg.ServerName)
		}

		client := &ldap.Client{Transport: sess}
		entries, err := client.Search(t.Context(), &ldap.SearchRequest{
			BaseObject: "dc=example,dc=com",
			Scope:      ldap.ScopeBaseObject,
			Filter:     &filter.Present{Attribute: "objectClass"},
		}).Collect()
		if err != nil {
			t.Fatalf("Search() error = %v", err)
		}
		if len(entries) != 1 || entries[0].ObjectName != "dc=example,dc=com" {
			t.Errorf("entries = %v, want 1 entry for dc=example,dc=com", entries)
		}
	})

	t.Run("fails when server refuses StartTLS", func(t *testing.T) {
		t.Parallel()
		// Server without TLSConfig rejects StartTLS via ProtocolDefaults.
		srv := &ldap.Server{Handler: newEchoMux(), ErrorLog: slog.New(slog.DiscardHandler)}
		ln := startServer(t, srv)

		var tracked *closeTrackingConn
		d := &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := pipeDialer(ln, nil)(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				tracked = &closeTrackingConn{Conn: nc}
				return tracked, nil
			},
			StartTLS:  true,
			TLSConfig: &tls.Config{InsecureSkipVerify: true},
		}
		sess, err := d.Dial(t.Context(), "ldap://dir.example.com")
		if err == nil {
			_ = sess.Close()
			t.Fatal("Dial() succeeded when server refused StartTLS, want error")
		}
		if tracked == nil || !tracked.closed.Load() {
			t.Error("underlying connection was not closed after StartTLS failure")
		}
	})

	t.Run("skips StartTLS when TLS is already active", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		srv := &ldap.Server{
			Handler:   newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		}
		ln := newPipeListener()
		serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

		d := &ldap.Dialer{
			DialContext: pipeDialer(ln, nil),
			StartTLS:    true,
			TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		}
		sess, err := d.Dial(t.Context(), "ldaps://dir.example.com")
		if err != nil {
			t.Fatalf("Dial(ldaps with StartTLS) error = %v", err)
		}
		defer sess.Close()

		if _, ok := sess.TLSConnectionState(); !ok {
			t.Fatal("TLSConnectionState() ok = false")
		}
		entries, err := (&ldap.Client{Transport: sess}).Search(t.Context(), &ldap.SearchRequest{
			BaseObject: "dc=example,dc=com",
			Scope:      ldap.ScopeBaseObject,
			Filter:     &filter.Present{Attribute: "objectClass"},
		}).Collect()
		if err != nil {
			t.Fatalf("Search() error = %v", err)
		}
		if len(entries) != 1 {
			t.Errorf("len(entries) = %d, want 1", len(entries))
		}
	})
}

func TestDialer_SessionConfigAndCancel(t *testing.T) {
	t.Parallel()

	t.Run("forwards MaxMessageSize and OnNotification", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		t.Cleanup(func() { _ = serverConn.Close() })

		gotNotif := make(chan ldap.OID, 1)
		d := &ldap.Dialer{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
			MaxMessageSize: 32,
			OnNotification: func(resp *ldap.ExtendedResponse, _ []ldap.Control) {
				gotNotif <- resp.Name
			},
		}
		sess, err := d.Dial(t.Context(), "ldap://example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()

		sc := ldap.NewConn(serverConn)
		const customOID ldap.OID = "1.2.3.4.5"
		mustWrite(t, sc, ldap.Message{
			ID: 0,
			Op: &ldap.ExtendedResponse{Name: customOID},
		})
		select {
		case got := <-gotNotif:
			if got != customOID {
				t.Errorf("OnNotification OID = %q, want %q", got, customOID)
			}
		case <-t.Context().Done():
			t.Fatal("timed out waiting for OnNotification")
		}

		// Oversized message exceeds MaxMessageSize; client closes the pipe as
		// soon as it reads the outer length, so WriteMessage may fail partway.
		_ = sc.WriteMessage(ldap.Message{
			ID: 0,
			Op: &ldap.ExtendedResponse{
				Name:  customOID,
				Value: make([]byte, 64),
			},
		})
		<-sess.Context().Done()
	})

	t.Run("canceled context does not dial", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		called := false
		d := &ldap.Dialer{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				called = true
				return nil, errors.New("unexpected dial")
			},
		}
		if _, err := d.Dial(ctx, "ldap://example.com"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Dial(canceled) error = %v, want context.Canceled", err)
		}
		if called {
			t.Error("DialContext called with canceled context")
		}
	})

	t.Run("package Dial rejects invalid URL and canceled context", func(t *testing.T) {
		t.Parallel()
		if _, err := ldap.Dial(t.Context(), "http://example.com"); err == nil {
			t.Fatal("Dial(http) succeeded, want error")
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := ldap.Dial(ctx, "ldap://example.com"); !errors.Is(err, context.Canceled) {
			t.Fatalf("Dial(canceled) error = %v, want context.Canceled", err)
		}
	})
}

func TestTransport_LazyDialAndReuse(t *testing.T) {
	t.Parallel()

	mux := newEchoMux(&ldap.SearchResultEntry{ObjectName: "cn=alice,dc=example,dc=com"})
	var gotAuthz atomic.Value
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		gotAuthz.Store(ldap.SessionFromContext(ctx).AuthzID())
		return w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=alice,dc=example,dc=com"})
	})
	srv := &ldap.Server{Handler: mux}
	ln := startServer(t, srv)

	var dials, connects atomic.Int32
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: pipeDialer(ln, func(string, string) { dials.Add(1) }),
		},
		OnConnect: func(ctx context.Context, s *ldap.ClientSession) error {
			connects.Add(1)
			return s.SimpleBind(ctx, "cn=app,dc=example,dc=com", []byte("secret"))
		},
	}
	defer tr.Close()

	// Creating the iterator must be lazy and not dial yet.
	req := &ldap.SearchRequest{
		BaseObject: "dc=example,dc=com",
		Scope:      ldap.ScopeWholeSubtree,
		Filter:     &filter.Present{Attribute: "objectClass"},
	}
	_ = tr.RoundTrip(t.Context(), req)
	if dials.Load() != 0 {
		t.Fatalf("dials before iteration = %d, want 0", dials.Load())
	}

	client := &ldap.Client{Transport: tr}
	for range 3 {
		entries, err := client.Search(t.Context(), req).Collect()
		if err != nil {
			t.Fatalf("Search() error = %v", err)
		}
		if len(entries) != 1 || entries[0].ObjectName != "cn=alice,dc=example,dc=com" {
			t.Fatalf("entries = %v, want 1 entry", entries)
		}
	}

	if dials.Load() != 1 {
		t.Errorf("dials = %d, want 1", dials.Load())
	}
	if connects.Load() != 1 {
		t.Errorf("OnConnect calls = %d, want 1", connects.Load())
	}
	if got, _ := gotAuthz.Load().(ldap.AuthzID); got.String() != "dn:cn=app,dc=example,dc=com" {
		t.Errorf("AuthzID = %q, want %q", got, "dn:cn=app,dc=example,dc=com")
	}
}

func TestTransport_OnConnectFailure(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
		ErrorLog: slog.New(slog.DiscardHandler),
	}
	ln := startServer(t, srv)

	wantErr := errors.New("auth failed")
	var attempts atomic.Int32
	var firstConn *closeTrackingConn
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := pipeDialer(ln, nil)(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if attempts.Load() == 0 {
					firstConn = &closeTrackingConn{Conn: nc}
					return firstConn, nil
				}
				return nc, nil
			},
		},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			if attempts.Add(1) == 1 {
				return wantErr
			}
			return nil
		},
	}
	defer tr.Close()

	client := &ldap.Client{Transport: tr}
	req := &ldap.SearchRequest{
		BaseObject: "dc=example,dc=com",
		Scope:      ldap.ScopeBaseObject,
		Filter:     &filter.Present{Attribute: "objectClass"},
	}

	if _, err := client.Search(t.Context(), req).Collect(); !errors.Is(err, wantErr) {
		t.Fatalf("first Search() error = %v, want %v", err, wantErr)
	}
	if firstConn == nil || !firstConn.closed.Load() {
		t.Error("first connection was not closed after OnConnect error")
	}

	entries, err := client.Search(t.Context(), req).Collect()
	if err != nil {
		t.Fatalf("second Search() error = %v", err)
	}
	if len(entries) != 1 {
		t.Errorf("len(entries) = %d, want 1", len(entries))
	}
	if attempts.Load() != 2 {
		t.Errorf("OnConnect attempts = %d, want 2", attempts.Load())
	}
}

func TestTransport_RejectedRequests(t *testing.T) {
	t.Parallel()

	cases := map[string]ldap.Request{
		"nil":      nil,
		"Bind":     &ldap.BindRequest{Version: 3},
		"Unbind":   &ldap.UnbindRequest{},
		"Abandon":  &ldap.AbandonRequest{MessageID: 1},
		"StartTLS": &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
	}

	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dialed := false
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						dialed = true
						return nil, errors.New("unexpected dial")
					},
				},
			}
			defer tr.Close()

			var gotErr error
			for _, err := range tr.RoundTrip(t.Context(), req) {
				gotErr = err
			}
			if gotErr == nil {
				t.Fatalf("RoundTrip(%T) error = nil, want error", req)
			}
			if dialed {
				t.Errorf("RoundTrip(%T) dialed before rejecting request", req)
			}
		})
	}
}

func TestTransport_ReconnectAfterDisconnect(t *testing.T) {
	t.Parallel()

	var addCalls atomic.Int32
	var mux ldap.ServeMux
	mux.HandleAdd(func(ctx context.Context, _ *ldap.AddRequest) error {
		if addCalls.Add(1) == 1 {
			// Drop the connection mid-request without replying.
			_ = ldap.SessionFromContext(ctx).Close()
			return ldap.ErrSessionClosed
		}
		return nil
	})
	srv := &ldap.Server{Handler: &mux, ErrorLog: slog.New(slog.DiscardHandler)}
	ln := startServer(t, srv)

	var dials, connects atomic.Int32
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: pipeDialer(ln, func(string, string) { dials.Add(1) }),
		},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			connects.Add(1)
			return nil
		},
	}
	defer tr.Close()

	client := &ldap.Client{Transport: tr}
	addReq := &ldap.AddRequest{Entry: "cn=alice,dc=example,dc=com"}

	// First Add fails because the server dropped the connection; must NOT silently retry.
	if err := client.Add(t.Context(), addReq); err == nil {
		t.Fatal("first Add() succeeded, want error after disconnect")
	}
	if addCalls.Load() != 1 {
		t.Fatalf("server Add calls after first request = %d, want 1 (no silent retry)", addCalls.Load())
	}

	// Next request sees the dead session and reconnects automatically.
	if err := client.Add(t.Context(), addReq); err != nil {
		t.Fatalf("second Add() error = %v", err)
	}
	if dials.Load() != 2 || connects.Load() != 2 {
		t.Errorf("dials=%d, connects=%d; want 2, 2", dials.Load(), connects.Load())
	}
}

func TestTransport_SingleflightDial(t *testing.T) {
	t.Parallel()

	t.Run("deduplicates concurrent dials", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
				ErrorLog: slog.New(slog.DiscardHandler),
			}
			ln := startServer(t, srv)

			dialStarted := make(chan struct{})
			releaseDial := make(chan struct{})
			var dials atomic.Int32

			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if dials.Add(1) == 1 {
							close(dialStarted)
							select {
							case <-releaseDial:
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
						return pipeDialer(ln, nil)(ctx, network, addr)
					},
				},
			}
			defer tr.Close()

			client := &ldap.Client{Transport: tr}
			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}

			const n = 5
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					_, errs[i] = client.Search(t.Context(), req).Collect()
				})
			}

			<-dialStarted
			synctest.Wait()
			close(releaseDial)
			wg.Wait()

			for i, err := range errs {
				if err != nil {
					t.Errorf("caller %d error = %v", i, err)
				}
			}
			if dials.Load() != 1 {
				t.Errorf("dials = %d, want 1", dials.Load())
			}
		})
	})

	t.Run("one waiter canceling does not abort dial for others", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
				ErrorLog: slog.New(slog.DiscardHandler),
			}
			ln := startServer(t, srv)

			dialStarted := make(chan struct{})
			releaseDial := make(chan struct{})
			var dials atomic.Int32

			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						close(dialStarted)
						select {
						case <-releaseDial:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
						return pipeDialer(ln, nil)(ctx, network, addr)
					},
				},
			}
			defer tr.Close()

			client := &ldap.Client{Transport: tr}
			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}

			shortCtx, shortCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer shortCancel()

			var errShort, errLong error
			var wg sync.WaitGroup
			wg.Go(func() {
				_, errShort = client.Search(shortCtx, req).Collect()
			})
			<-dialStarted
			wg.Go(func() {
				_, errLong = client.Search(t.Context(), req).Collect()
			})
			synctest.Wait()

			// Advance past shortCtx's deadline; shared dial must keep running for long caller.
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()

			close(releaseDial)
			wg.Wait()

			if !errors.Is(errShort, context.DeadlineExceeded) {
				t.Errorf("short caller error = %v, want context.DeadlineExceeded", errShort)
			}
			if errLong != nil {
				t.Errorf("long caller error = %v, want nil", errLong)
			}
			if dials.Load() != 1 {
				t.Errorf("dials = %d, want 1", dials.Load())
			}
		})
	})

	t.Run("all waiters canceling cancels shared dial and allows next caller to start fresh dial", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{Handler: newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"})}
			ln := startServer(t, srv)

			firstCanceled := make(chan struct{})
			releaseFirst := make(chan struct{})
			var dials atomic.Int32
			type traceKey struct{}
			var secondTrace string

			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if dials.Add(1) == 1 {
							<-ctx.Done()
							close(firstCanceled)
							// Remain blocked after cancellation to verify a new
							// caller does not join this canceled dial.
							<-releaseFirst
							return nil, ctx.Err()
						}
						secondTrace, _ = ctx.Value(traceKey{}).(string)
						return pipeDialer(ln, nil)(ctx, network, addr)
					},
				},
			}
			defer tr.Close()

			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}
			client := &ldap.Client{Transport: tr}

			ctx1, cancel1 := context.WithCancel(t.Context())
			done1 := make(chan error, 1)
			go func() {
				_, err := client.Search(ctx1, req).Collect()
				done1 <- err
			}()

			synctest.Wait()
			cancel1()

			if err := <-done1; !errors.Is(err, context.Canceled) {
				t.Fatalf("first Search() error = %v, want context.Canceled", err)
			}
			<-firstCanceled

			// Second caller arrives while first dial is still exiting; it must
			// start a new dial and succeed, inheriting its context values.
			ctx2 := context.WithValue(t.Context(), traceKey{}, "trace-2")
			entries, err := client.Search(ctx2, req).Collect()
			if err != nil {
				t.Fatalf("second Search() error = %v, want nil", err)
			}
			if len(entries) != 1 {
				t.Errorf("len(entries) = %d, want 1", len(entries))
			}
			if secondTrace != "trace-2" {
				t.Errorf("DialContext trace value = %q, want %q", secondTrace, "trace-2")
			}
			if dials.Load() != 2 {
				t.Errorf("dials = %d, want 2", dials.Load())
			}

			close(releaseFirst)
			synctest.Wait()
		})
	})
}

func TestTransport_IdleTimeout(t *testing.T) {
	t.Parallel()

	t.Run("explicit timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			releaseSearch := make(chan struct{})
			searchStarted := make(chan struct{}, 1)
			var holdFirst atomic.Bool
			holdFirst.Store(true)

			var mux ldap.ServeMux
			mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
				if holdFirst.CompareAndSwap(true, false) {
					searchStarted <- struct{}{}
					select {
					case <-releaseSearch:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"})
			})
			srv := &ldap.Server{Handler: &mux, ErrorLog: slog.New(slog.DiscardHandler)}
			ln := startServer(t, srv)

			var dials atomic.Int32
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: pipeDialer(ln, func(string, string) { dials.Add(1) }),
				},
				IdleTimeout: 5 * time.Second,
			}
			defer tr.Close()

			client := &ldap.Client{Transport: tr}
			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}

			// Hold first request open longer than IdleTimeout; session must stay alive.
			done := make(chan error, 1)
			go func() {
				_, err := client.Search(t.Context(), req).Collect()
				done <- err
			}()
			<-searchStarted
			time.Sleep(10 * time.Second)
			synctest.Wait()
			close(releaseSearch)
			if err := <-done; err != nil {
				t.Fatalf("first Search() error = %v", err)
			}

			// Activity before IdleTimeout keeps reusing the same session.
			time.Sleep(3 * time.Second)
			synctest.Wait()
			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("second Search() error = %v", err)
			}
			if dials.Load() != 1 {
				t.Fatalf("dials before idle expiry = %d, want 1", dials.Load())
			}

			// Stay idle past IdleTimeout; managed session closes and next request redials.
			time.Sleep(6 * time.Second)
			synctest.Wait()
			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("third Search() error = %v", err)
			}
			if dials.Load() != 2 {
				t.Errorf("dials after idle expiry = %d, want 2", dials.Load())
			}
		})
	})

	t.Run("default timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
				ErrorLog: slog.New(slog.DiscardHandler),
			}
			ln := startServer(t, srv)

			var dials atomic.Int32
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: pipeDialer(ln, func(string, string) { dials.Add(1) }),
				},
			}
			defer tr.Close()

			client := &ldap.Client{Transport: tr}
			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}

			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("first Search() error = %v", err)
			}
			time.Sleep(60 * time.Second)
			synctest.Wait()
			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("second Search() error = %v", err)
			}
			if dials.Load() != 1 {
				t.Fatalf("dials at 60s = %d, want 1", dials.Load())
			}

			time.Sleep(91 * time.Second)
			synctest.Wait()
			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("third Search() error = %v", err)
			}
			if dials.Load() != 2 {
				t.Errorf("dials after 90s default idle timeout = %d, want 2", dials.Load())
			}
		})
	})

	t.Run("negative disables idle closing", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
				ErrorLog: slog.New(slog.DiscardHandler),
			}
			ln := startServer(t, srv)

			var dials atomic.Int32
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: pipeDialer(ln, func(string, string) { dials.Add(1) }),
				},
				IdleTimeout: -1,
			}
			defer tr.Close()

			client := &ldap.Client{Transport: tr}
			req := &ldap.SearchRequest{
				BaseObject: "dc=example,dc=com",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			}

			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("first Search() error = %v", err)
			}
			time.Sleep(10 * time.Minute)
			synctest.Wait()
			if _, err := client.Search(t.Context(), req).Collect(); err != nil {
				t.Fatalf("second Search() error = %v", err)
			}
			if dials.Load() != 1 {
				t.Errorf("dials with IdleTimeout=-1 = %d, want 1", dials.Load())
			}
		})
	})
}

func TestTransport_Close(t *testing.T) {
	t.Parallel()

	t.Run("closes managed session and rejects future requests", func(t *testing.T) {
		t.Parallel()
		srv := &ldap.Server{
			Handler:  newEchoMux(&ldap.SearchResultEntry{ObjectName: "dc=example,dc=com"}),
			ErrorLog: slog.New(slog.DiscardHandler),
		}
		ln := startServer(t, srv)

		var dials atomic.Int32
		var tracked *closeTrackingConn
		tr := &ldap.Transport{
			URL: "ldap://example.com",
			Dialer: &ldap.Dialer{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					dials.Add(1)
					nc, err := pipeDialer(ln, nil)(ctx, network, addr)
					if err != nil {
						return nil, err
					}
					tracked = &closeTrackingConn{Conn: nc}
					return tracked, nil
				},
			},
		}

		client := &ldap.Client{Transport: tr}
		req := &ldap.SearchRequest{
			BaseObject: "dc=example,dc=com",
			Scope:      ldap.ScopeBaseObject,
			Filter:     &filter.Present{Attribute: "objectClass"},
		}
		if _, err := client.Search(t.Context(), req).Collect(); err != nil {
			t.Fatalf("Search() error = %v", err)
		}

		if err := tr.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if err := tr.Close(); err != nil {
			t.Fatalf("second Close() error = %v", err)
		}
		if tracked == nil || !tracked.closed.Load() {
			t.Error("managed connection was not closed by Close()")
		}

		if _, err := client.Search(t.Context(), req).Collect(); !errors.Is(err, ldap.ErrTransportClosed) {
			t.Fatalf("Search() after Close error = %v, want ErrTransportClosed", err)
		}
		if dials.Load() != 1 {
			t.Errorf("dials = %d, want 1", dials.Load())
		}
	})

	t.Run("cancels in-flight dial", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			dialCanceled := make(chan struct{})
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						<-ctx.Done()
						close(dialCanceled)
						return nil, ctx.Err()
					},
				},
			}

			done := make(chan error, 1)
			go func() {
				_, err := (&ldap.Client{Transport: tr}).Search(t.Context(), &ldap.SearchRequest{
					BaseObject: "dc=example,dc=com",
					Scope:      ldap.ScopeBaseObject,
					Filter:     &filter.Present{Attribute: "objectClass"},
				}).Collect()
				done <- err
			}()

			synctest.Wait()
			if err := tr.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}

			if err := <-done; !errors.Is(err, ldap.ErrTransportClosed) {
				t.Fatalf("Search() error = %v, want ErrTransportClosed", err)
			}
			<-dialCanceled
		})
	})
}
