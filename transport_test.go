package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
)

// succeed is an [ldap.HandlerFunc] that sends [ldap.ResultSuccess] for each
// request.
func succeed(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
	_ = ldap.WriteResult(w, msg.Op, ldap.Result{Code: ldap.ResultSuccess})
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
				srv := &ldap.Server{
					TLSConfig: &tls.Config{
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							gotSNI = hello.ServerName
							return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
						},
					},
				}
				ln := newPipeListener()
				if tc.wantTLS {
					serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
				} else {
					serveBackground(t, srv, func() { _ = srv.Serve(ln) })
				}

				var gotNetwork, gotAddr string
				tlsCfg := &tls.Config{InsecureSkipVerify: true}
				d := &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						gotNetwork, gotAddr = network, addr
						return ln.DialContext(ctx, network, addr)
					},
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
				if gotSNI != tc.wantSNI {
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
			"ldapi host":          "ldapi://localhost",
			"ldapi host and path": "ldapi://localhost/tmp/s",
			"ldapi bad escape":    "ldapi://%ZZ",
		}

		for name, rawURL := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						t.Error("DialContext was called")
						return nil, errors.New("unexpected dial")
					},
				}
				if _, err := d.Dial(t.Context(), rawURL); err == nil {
					t.Errorf("Dial(%q) error = nil, want non-nil", rawURL)
				}
			})
		}
	})
}

func TestDialer_StartTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)

	t.Run("Upgrades", func(t *testing.T) {
		t.Parallel()
		var gotSNI string
		ln := startServer(t, &ldap.Server{
			TLSConfig: &tls.Config{
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					gotSNI = hello.ServerName
					return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
				},
			},
		})
		d := &ldap.Dialer{
			DialContext: ln.DialContext,
			StartTLS:    true,
			TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		}
		sess, err := d.Dial(t.Context(), "ldap://dir.example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()

		if _, ok := sess.TLSConnectionState(); !ok {
			t.Error("TLSConnectionState() ok = false, want true")
		}
		if gotSNI != "dir.example.com" {
			t.Errorf("TLS ServerName = %q, want dir.example.com", gotSNI)
		}
	})

	t.Run("RefusedByServer", func(t *testing.T) {
		t.Parallel()
		// The server has no TLSConfig.
		ln := startServer(t, &ldap.Server{})

		var conn *closeTrackingConn
		d := &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := ln.DialContext(ctx, network, addr)
				conn = &closeTrackingConn{Conn: nc}
				return conn, err
			},
			StartTLS:  true,
			TLSConfig: &tls.Config{InsecureSkipVerify: true},
		}
		if _, err := d.Dial(t.Context(), "ldap://dir.example.com"); err == nil {
			t.Fatal("Dial() error = nil, want non-nil")
		}
		if !conn.closed.Load() {
			t.Error("connection was not closed after StartTLS failure")
		}
	})

	t.Run("SkippedWithImplicitTLS", func(t *testing.T) {
		t.Parallel()
		srv := &ldap.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
		ln := newPipeListener()
		serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

		d := &ldap.Dialer{
			DialContext: ln.DialContext,
			StartTLS:    true,
			TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		}
		// The server rejects StartTLS on a TLS connection, so Dial fails if it
		// sends the request.
		sess, err := d.Dial(t.Context(), "ldaps://dir.example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()
	})
}

func TestDialer_SessionConfig(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	notified := make(chan ldap.OID, 1)
	d := &ldap.Dialer{
		DialContext:    func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
		MaxMessageSize: 32,
		OnNotification: func(resp *ldap.ExtendedResponse, _ []ldap.Control) { notified <- resp.Name },
	}
	sess, err := d.Dial(t.Context(), "ldap://example.com")
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer sess.Close()

	srv := ldap.NewConn(serverConn)
	mustWrite(t, srv, ldap.Message{Op: &ldap.ExtendedResponse{Name: "1.2.3.4.5"}})
	if got := <-notified; got != "1.2.3.4.5" {
		t.Errorf("OnNotification name = %q, want 1.2.3.4.5", got)
	}

	// The client closes the connection when it reads the message header, so
	// WriteMessage can fail.
	_ = srv.WriteMessage(ldap.Message{Op: &ldap.ExtendedResponse{Value: make([]byte, 64)}})
	<-sess.Context().Done()
	if cause := context.Cause(sess.Context()); !errors.Is(cause, ldap.ErrMessageTooLarge) {
		t.Errorf("context.Cause() = %v, want ErrMessageTooLarge", cause)
	}
}

func TestDial(t *testing.T) {
	t.Parallel()

	if _, err := ldap.Dial(t.Context(), "http://example.com"); err == nil {
		t.Error("Dial(http) error = nil, want non-nil")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ldap.Dial(ctx, "ldap://example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("Dial(canceled) error = %v, want context.Canceled", err)
	}
}

func TestTransport_LazyDialAndReuse(t *testing.T) {
	t.Parallel()

	var got []string
	ln := startServer(t, &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			got = append(got, fmt.Sprintf("%T", msg.Op))
			succeed(ctx, w, msg)
		}),
	})

	var dials int
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials++
				return ln.DialContext(ctx, network, addr)
			},
		},
		OnConnect: func(ctx context.Context, s *ldap.ClientSession) error {
			return s.SimpleBind(ctx, "cn=app", []byte("secret"))
		},
	}
	defer tr.Close()

	_ = tr.RoundTrip(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
	if dials != 0 {
		t.Fatalf("dials before iteration = %d, want 0", dials)
	}

	client := &ldap.Client{Transport: tr}
	for range 2 {
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del() error = %v", err)
		}
	}
	if dials != 1 {
		t.Errorf("dials = %d, want 1", dials)
	}
	if want := []string{"*ldap.BindRequest", "*ldap.DelRequest", "*ldap.DelRequest"}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

func TestTransport_OnConnectFailure(t *testing.T) {
	t.Parallel()

	ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

	wantErr := errors.New("auth failed")
	var conns []*closeTrackingConn
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := ln.DialContext(ctx, network, addr)
				conns = append(conns, &closeTrackingConn{Conn: nc})
				return conns[len(conns)-1], err
			},
		},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			if len(conns) == 1 {
				return wantErr
			}
			return nil
		},
	}
	defer tr.Close()
	client := &ldap.Client{Transport: tr}

	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); !errors.Is(err, wantErr) {
		t.Fatalf("first Del() error = %v, want %v", err, wantErr)
	}
	if !conns[0].closed.Load() {
		t.Error("connection was not closed after OnConnect error")
	}
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("second Del() error = %v", err)
	}
	if len(conns) != 2 {
		t.Errorf("dials = %d, want 2", len(conns))
	}
}

func TestTransport_RejectedRequests(t *testing.T) {
	t.Parallel()

	tests := map[string]ldap.Request{
		"Bind":     &ldap.BindRequest{Version: 3},
		"Unbind":   &ldap.UnbindRequest{},
		"Abandon":  &ldap.AbandonRequest{MessageID: 1},
		"StartTLS": &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
	}
	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						t.Error("DialContext was called")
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
				t.Errorf("RoundTrip(%T) error = nil, want non-nil", req)
			}
		})
	}
}

func TestTransport_ReconnectAfterDisconnect(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	ln := startServer(t, &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			if requests.Add(1) == 1 {
				_ = ldap.SessionFromContext(ctx).Close()
				return
			}
			succeed(ctx, w, msg)
		}),
	})

	var connects int
	tr := &ldap.Transport{
		URL:    "ldap://example.com",
		Dialer: &ldap.Dialer{DialContext: ln.DialContext},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			connects++
			return nil
		},
	}
	defer tr.Close()
	client := &ldap.Client{Transport: tr}

	// The server can already have processed the request, so the transport must
	// not send it again.
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err == nil {
		t.Fatal("first Del() error = nil, want non-nil")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("second Del() error = %v", err)
	}
	if connects != 2 {
		t.Errorf("OnConnect calls = %d, want 2", connects)
	}
}

func TestTransport_SharedDial(t *testing.T) {
	t.Parallel()

	t.Run("Concurrent", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

			release := make(chan struct{})
			var dials atomic.Int32
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						<-release
						return ln.DialContext(ctx, network, addr)
					},
				},
			}
			defer tr.Close()
			client := &ldap.Client{Transport: tr}

			// A caller that gives up must not cancel the dial for the others.
			ctx, cancel := context.WithCancel(t.Context())
			canceled := make(chan error, 1)
			go func() { canceled <- client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()

			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
						t.Errorf("Del() error = %v", err)
					}
				})
			}
			synctest.Wait()

			cancel()
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Errorf("canceled Del() error = %v, want context.Canceled", err)
			}
			close(release)
			wg.Wait()
			if got := dials.Load(); got != 1 {
				t.Errorf("dials = %d, want 1", got)
			}
		})
	})

	t.Run("AllCallersCanceled", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

			type traceKey struct{}
			firstCanceled := make(chan struct{})
			releaseFirst := make(chan struct{})
			defer close(releaseFirst)
			var dials atomic.Int32
			var gotTrace any
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if dials.Add(1) == 1 {
							<-ctx.Done()
							close(firstCanceled)
							<-releaseFirst
							return nil, ctx.Err()
						}
						gotTrace = ctx.Value(traceKey{})
						return ln.DialContext(ctx, network, addr)
					},
				},
			}
			defer tr.Close()
			client := &ldap.Client{Transport: tr}

			ctx, cancel := context.WithCancel(t.Context())
			canceled := make(chan error, 1)
			go func() { canceled <- client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()
			cancel()
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled Del() error = %v, want context.Canceled", err)
			}
			<-firstCanceled

			// The canceled dial has not returned yet. A new caller must not join it.
			ctx = context.WithValue(t.Context(), traceKey{}, "trace")
			if err := client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Fatalf("Del() error = %v", err)
			}
			if gotTrace != "trace" {
				t.Errorf("DialContext context value = %v, want trace", gotTrace)
			}
		})
	})
}

func TestTransport_IdleTimeout(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		timeout   time.Duration
		idle      time.Duration
		wantDials int
	}{
		"BeforeTimeout":    {timeout: 5 * time.Second, idle: 4 * time.Second, wantDials: 1},
		"AfterTimeout":     {timeout: 5 * time.Second, idle: 6 * time.Second, wantDials: 2},
		"ZeroUsesDefault":  {timeout: 0, idle: 24 * time.Hour, wantDials: 2},
		"NegativeDisables": {timeout: -1, idle: 24 * time.Hour, wantDials: 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

				var dials int
				tr := &ldap.Transport{
					URL: "ldap://example.com",
					Dialer: &ldap.Dialer{
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							dials++
							return ln.DialContext(ctx, network, addr)
						},
					},
					IdleTimeout: tc.timeout,
				}
				defer tr.Close()
				client := &ldap.Client{Transport: tr}

				if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
					t.Fatalf("first Del() error = %v", err)
				}
				time.Sleep(tc.idle)
				synctest.Wait()
				if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
					t.Fatalf("second Del() error = %v", err)
				}
				if dials != tc.wantDials {
					t.Errorf("dials = %d, want %d", dials, tc.wantDials)
				}
			})
		})
	}

	t.Run("InFlightRequest", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var mux ldap.ServeMux
			mux.HandleDel(func(context.Context, *ldap.DelRequest) error {
				time.Sleep(10 * time.Second)
				return nil
			})
			ln := startServer(t, &ldap.Server{Handler: &mux})
			tr := &ldap.Transport{
				URL:         "ldap://example.com",
				Dialer:      &ldap.Dialer{DialContext: ln.DialContext},
				IdleTimeout: 5 * time.Second,
			}
			defer tr.Close()

			if err := (&ldap.Client{Transport: tr}).Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Errorf("Del() error = %v", err)
			}
		})
	})
	t.Run("ShortTimeoutDuringDialHandoff", func(t *testing.T) {
		t.Parallel()
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
		tr := &ldap.Transport{
			URL:         "ldap://example.com",
			Dialer:      &ldap.Dialer{DialContext: ln.DialContext},
			IdleTimeout: time.Nanosecond,
		}
		defer tr.Close()

		client := &ldap.Client{Transport: tr}
		for range 10 {
			if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Fatalf("Del() error = %v", err)
			}
		}
	})
}

func TestTransport_Close(t *testing.T) {
	t.Parallel()

	t.Run("ManagedSession", func(t *testing.T) {
		t.Parallel()
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

		var conn *closeTrackingConn
		tr := &ldap.Transport{
			URL: "ldap://example.com",
			Dialer: &ldap.Dialer{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					nc, err := ln.DialContext(ctx, network, addr)
					conn = &closeTrackingConn{Conn: nc}
					return conn, err
				},
			},
		}
		client := &ldap.Client{Transport: tr}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del() error = %v", err)
		}

		if err := tr.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if err := tr.Close(); err != nil {
			t.Errorf("second Close() error = %v", err)
		}
		if !conn.closed.Load() {
			t.Error("managed connection was not closed")
		}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); !errors.Is(err, ldap.ErrTransportClosed) {
			t.Errorf("Del() after Close error = %v, want ErrTransportClosed", err)
		}
	})

	t.Run("InFlightDial", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						<-ctx.Done()
						return nil, ctx.Err()
					},
				},
			}
			done := make(chan error, 1)
			go func() {
				done <- (&ldap.Client{Transport: tr}).Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
			}()
			synctest.Wait()

			if err := tr.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if err := <-done; !errors.Is(err, ldap.ErrTransportClosed) {
				t.Errorf("Del() error = %v, want ErrTransportClosed", err)
			}
		})
	})
}
