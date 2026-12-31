package ldap_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestWriteResult(t *testing.T) {
	t.Parallel()

	res := ldap.Result{
		Code:              ldap.ResultNoSuchObject,
		MatchedDN:         "dc=example,dc=com",
		DiagnosticMessage: "missing",
		Referral:          []ldap.URI{"ldap://other.example.com"},
	}
	ctrl := ldap.Control{Type: "1.2.3.4", Value: []byte("c")}

	tests := map[string]struct {
		op   ldap.ProtocolOp
		want ldap.ResponseOp
	}{
		"Bind":     {&ldap.BindRequest{}, &ldap.BindResponse{Result: res}},
		"Search":   {&ldap.SearchRequest{}, &ldap.SearchResultDone{Result: res}},
		"Modify":   {&ldap.ModifyRequest{}, &ldap.ModifyResponse{Result: res}},
		"Add":      {&ldap.AddRequest{}, &ldap.AddResponse{Result: res}},
		"Del":      {&ldap.DelRequest{}, &ldap.DelResponse{Result: res}},
		"ModifyDN": {&ldap.ModifyDNRequest{}, &ldap.ModifyDNResponse{Result: res}},
		"Compare":  {&ldap.CompareRequest{}, &ldap.CompareResponse{Result: res}},
		"Extended": {&ldap.ExtendedRequest{}, &ldap.ExtendedResponse{Result: res}},
		"Unbind":   {&ldap.UnbindRequest{}, nil},
		"Abandon":  {&ldap.AbandonRequest{}, nil},
		"Response": {&ldap.AddResponse{}, nil},
		"Nil":      {nil, nil},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &fakeResponseWriter{}
			if err := ldap.WriteResult(w, tc.op, res, ctrl); err != nil {
				t.Fatalf("WriteResult(%T) error = %v", tc.op, err)
			}
			if tc.want == nil {
				if len(w.written) != 0 {
					t.Fatalf("WriteResult(%T) wrote %d responses, want 0", tc.op, len(w.written))
				}
				return
			}
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].Op, tc.want) || !reflect.DeepEqual(w.written[0].Controls, []ldap.Control{ctrl}) {
				t.Fatalf("WriteResult(%T) wrote %#v, want [%#v with ctrl]", tc.op, w.written, tc.want)
			}
		})
	}

	t.Run("PropagatesWriteError", func(t *testing.T) {
		t.Parallel()
		w := &fakeResponseWriter{err: ldap.ErrRequestAbandoned}
		if err := ldap.WriteResult(w, &ldap.DelRequest{}, res); !errors.Is(err, ldap.ErrRequestAbandoned) {
			t.Fatalf("WriteResult() error = %v, want ErrRequestAbandoned", err)
		}
	})
}

func TestServer_DefaultHandler(t *testing.T) {
	t.Parallel()

	c := dialServer(t, startServer(t, &ldap.Server{}))
	got := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=a"}})
	want := ldap.Message{ID: 1, Op: &ldap.DelResponse{Code: ldap.ResultUnwillingToPerform}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, want %#v", got, want)
	}
}

func TestServer_Contexts(t *testing.T) {
	t.Parallel()

	t.Run("PlainContextReturnsNil", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		if got := ldap.SessionFromContext(ctx); got != nil {
			t.Errorf("SessionFromContext(plain) = %v, want nil", got)
		}
		if got := ldap.ServerFromContext(ctx); got != nil {
			t.Errorf("ServerFromContext(plain) = %v, want nil", got)
		}
	})

	t.Run("PropagationAndCloseCancellation", func(t *testing.T) {
		t.Parallel()

		type key string
		const (
			baseKey key = "base"
			sessKey key = "sess"
		)

		ctxCanceled := make(chan error, 1)
		var srv *ldap.Server
		srv = &ldap.Server{
			BaseContext: func(net.Listener) context.Context {
				return context.WithValue(context.Background(), baseKey, "from-base")
			},
			SessionContext: func(ctx context.Context, s *ldap.ServerSession) context.Context {
				if ldap.SessionFromContext(ctx) != s {
					t.Error("SessionFromContext mismatch in SessionContext")
				}
				if ldap.ServerFromContext(ctx) != srv {
					t.Error("ServerFromContext mismatch in SessionContext")
				}
				if s.LocalAddr() == nil || s.RemoteAddr() == nil {
					t.Error("session addresses must be non-nil")
				}
				context.AfterFunc(ctx, func() { ctxCanceled <- context.Cause(ctx) })
				return context.WithValue(ctx, sessKey, "from-session")
			},
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				if ctx.Value(baseKey) != "from-base" || ctx.Value(sessKey) != "from-session" {
					t.Error("context values from BaseContext/SessionContext missing")
				}
				if ldap.ServerFromContext(ctx) != srv {
					t.Error("ServerFromContext mismatch in handler")
				}
				if ldap.SessionFromContext(ctx) == nil {
					t.Error("SessionFromContext nil in handler")
				}
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}

		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

		_ = c.Close()
		if cause := <-ctxCanceled; !errors.Is(cause, ldap.ErrSessionClosed) {
			t.Fatalf("context.Cause(ctx) = %v, want ErrSessionClosed", cause)
		}
	})
}

func TestServer_Synchronous(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		synchronous func(ldap.Message) bool
		firstOp     ldap.ProtocolOp
		firstResp   ldap.ResponseOp
	}{
		"BuiltInBind": {
			firstOp:   &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			firstResp: &ldap.BindResponse{Code: ldap.ResultSuccess},
		},
		"CustomHook": {
			synchronous: func(msg ldap.Message) bool {
				_, ok := msg.Op.(*ldap.DelRequest)
				return ok
			},
			firstOp:   &ldap.DelRequest{Entry: "cn=x"},
			firstResp: &ldap.DelResponse{Code: ldap.ResultSuccess},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				var secondSeen atomic.Bool

				srv := &ldap.Server{
					Synchronous: tc.synchronous,
					Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
						switch msg.ID {
						case 1:
							close(entered)
							<-release
							if secondSeen.Load() {
								t.Error("second message was dispatched while synchronous handler was active")
							}
							_ = w.WriteResponse(tc.firstResp)
						case 2:
							secondSeen.Store(true)
							_ = w.WriteResponse(&ldap.CompareResponse{Code: ldap.ResultCompareTrue})
						}
					}),
				}
				c := dialServer(t, startServer(t, srv))

				mustWrite(t, c, ldap.Message{ID: 1, Op: tc.firstOp})
				<-entered

				// net.Pipe is unbuffered; WriteMessage blocks until the server reads it.
				writeDone := make(chan error, 1)
				go func() {
					writeDone <- c.WriteMessage(ldap.Message{
						ID: 2,
						Op: &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
					})
				}()

				synctest.Wait()
				select {
				case err := <-writeDone:
					t.Fatalf("server read second message while synchronous handler was active (err = %v)", err)
				default:
				}

				close(release)
				mustRead(t, c)
				if err := <-writeDone; err != nil {
					t.Fatalf("WriteMessage(2) error = %v", err)
				}
				mustRead(t, c)
			})
		})
	}
}

func TestServer_PanicRecovery(t *testing.T) {
	t.Parallel()

	logger, logBuf := newTestLogger()
	srv := &ldap.Server{
		ErrorLog: logger,
		Handler: ldap.HandlerFunc(func(context.Context, ldap.ResponseWriter, ldap.Message) {
			panic("boom")
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
	if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadMessage after panic error = %v, want io.EOF", err)
	}
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if !strings.Contains(logBuf.String(), "boom") {
		t.Fatalf("ErrorLog = %q, want panic value %q", logBuf.String(), "boom")
	}
}

func TestServer_TLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	certFile, keyFile := writeCertFiles(t, cert)

	type wrappedTLSConn struct {
		*tls.Conn
	}

	modes := map[string]func(t *testing.T, srv *ldap.Server) *ldap.Conn{
		"ServeTLSConfig": func(t *testing.T, srv *ldap.Server) *ldap.Conn {
			t.Helper()
			srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
			return dialTLSServer(t, ln)
		},
		"ServeTLSFiles": func(t *testing.T, srv *ldap.Server) *ldap.Conn {
			t.Helper()
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, certFile, keyFile) })
			return dialTLSServer(t, ln)
		},
		"WrappedTLSConn": func(t *testing.T, srv *ldap.Server) *ldap.Conn {
			t.Helper()
			base := newPipeListener()
			serverCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
			wln := &wrappedListener{
				Listener: base,
				accept: func() (net.Conn, error) {
					nc, err := base.Accept()
					if err != nil {
						return nil, err
					}
					return wrappedTLSConn{Conn: tls.Server(nc, serverCfg)}, nil
				},
			}
			serveBackground(t, srv, func() { _ = srv.Serve(wln) })
			return dialTLSServer(t, base)
		},
		"PreHandshakenWithoutHandshakeContext": func(t *testing.T, srv *ldap.Server) *ldap.Conn {
			t.Helper()
			base := newPipeListener()
			wln := &wrappedListener{
				Listener: base,
				accept: func() (net.Conn, error) {
					nc, err := base.Accept()
					if err != nil {
						return nil, err
					}
					return preHandshakenTLSConn{Conn: nc}, nil
				},
			}
			serveBackground(t, srv, func() { _ = srv.Serve(wln) })
			return dialServer(t, base)
		},
	}

	for name, start := range modes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			sessCtxTLS := make(chan bool, 1)
			handlerTLS := make(chan bool, 1)
			srv := &ldap.Server{
				SessionContext: func(ctx context.Context, s *ldap.ServerSession) context.Context {
					_, ok := s.TLSConnectionState()
					sessCtxTLS <- ok
					return ctx
				},
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_, ok := ldap.SessionFromContext(ctx).TLSConnectionState()
					handlerTLS <- ok
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}

			c := start(t, srv)
			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

			if !<-sessCtxTLS {
				t.Fatal("TLSConnectionState was false in SessionContext")
			}
			if !<-handlerTLS {
				t.Fatal("TLSConnectionState was false in handler")
			}
		})
	}

	t.Run("HandshakeTimeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			logger, logBuf := newTestLogger()
			srv := &ldap.Server{
				TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
				ErrorLog:  logger,
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{ReadTimeout: 5 * time.Second}
				},
			}
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

			raw := ln.dial(t)
			defer raw.Close()

			var buf [1]byte
			if _, err := raw.Read(buf[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("Read after handshake timeout = %v, want io.EOF", err)
			}
			if err := srv.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			if logBuf.Len() == 0 {
				t.Fatal("expected handshake timeout to be logged to ErrorLog")
			}
		})
	})

	t.Run("ShutdownAbortsPendingHandshake", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			}

			ln := newPipeListener()
			serveErr := make(chan error, 1)
			go func() { serveErr <- srv.ServeTLS(ln, "", "") }()

			raw := ln.dial(t)
			defer raw.Close()
			synctest.Wait()

			if err := srv.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown() with stalled TLS handshake error = %v", err)
			}
			if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
				t.Fatalf("ServeTLS() error = %v, want ErrServerClosed", err)
			}
		})
	})
}

func TestServer_ServeAcceptError(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("accept failed")
	base := newPipeListener()
	broken := &wrappedListener{
		Listener: base,
		accept:   func() (net.Conn, error) { return nil, sentinel },
	}

	srv := &ldap.Server{}
	if err := srv.Serve(broken); !errors.Is(err, sentinel) {
		t.Fatalf("Serve() error = %v, want %v", err, sentinel)
	}
	if !base.isClosed() {
		t.Fatal("Serve() did not close listener on accept error")
	}
}

func TestServer_Shutdown(t *testing.T) {
	t.Parallel()

	t.Run("DrainsInFlightAndSendsNotice", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			reqStarted := make(chan struct{})
			releaseReq := make(chan struct{})
			hookCalled := make(chan struct{})

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					close(reqStarted)
					<-releaseReq
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			srv.RegisterOnShutdown(func() { close(hookCalled) })

			ln := newPipeListener()
			serveErr := make(chan error, 1)
			go func() { serveErr <- srv.Serve(ln) }()

			c := dialServer(t, ln)
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			<-reqStarted

			shutdownErr := make(chan error, 1)
			go func() { shutdownErr <- srv.Shutdown(t.Context()) }()

			<-hookCalled
			if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
				t.Fatalf("Serve() error = %v, want ErrServerClosed", err)
			}
			if !ln.isClosed() {
				t.Fatal("listener was not closed by Shutdown")
			}

			// Shutdown must wait for the in-flight request to finish.
			synctest.Wait()
			select {
			case err := <-shutdownErr:
				t.Fatalf("Shutdown returned early while request was in flight: %v", err)
			default:
			}

			close(releaseReq)

			resp := mustRead(t, c)
			if resp.ID != 1 {
				t.Fatalf("response ID = %d, want 1", resp.ID)
			}
			assertDisconnectNotice(t, c, ldap.ResultUnavailable)

			if err := <-shutdownErr; err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
		})
	})

	t.Run("ContextExpiry", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			reqStarted := make(chan struct{})
			reqDone := make(chan struct{})

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
					close(reqStarted)
					<-ctx.Done()
					close(reqDone)
				}),
			}

			ln := newPipeListener()
			serveDone := make(chan struct{})
			go func() {
				defer close(serveDone)
				_ = srv.Serve(ln)
			}()

			c := dialServer(t, ln)
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			<-reqStarted

			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Shutdown(short) error = %v, want DeadlineExceeded", err)
			}

			synctest.Wait()
			select {
			case <-reqDone:
				t.Fatal("handler context was canceled before Close")
			default:
			}

			if err := srv.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			<-reqDone
			<-serveDone
		})
	})

	t.Run("ReuseReturnsErrServerClosed", func(t *testing.T) {
		t.Parallel()

		var shutdown, closed ldap.Server
		if err := shutdown.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if err := closed.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		tests := map[string]func(*ldap.Server) error{
			"Serve":             func(srv *ldap.Server) error { return srv.Serve(newPipeListener()) },
			"ServeTLS":          func(srv *ldap.Server) error { return srv.ServeTLS(newPipeListener(), "", "") },
			"ListenAndServe":    (*ldap.Server).ListenAndServe,
			"ListenAndServeTLS": func(srv *ldap.Server) error { return srv.ListenAndServeTLS("", "") },
		}
		for name, serve := range tests {
			if err := serve(&shutdown); !errors.Is(err, ldap.ErrServerClosed) {
				t.Errorf("%s() after Shutdown error = %v, want ErrServerClosed", name, err)
			}
			if err := serve(&closed); !errors.Is(err, ldap.ErrServerClosed) {
				t.Errorf("%s() after Close error = %v, want ErrServerClosed", name, err)
			}
		}
	})

	t.Run("RegisterOnShutdownNilPanics", func(t *testing.T) {
		t.Parallel()
		srv := &ldap.Server{}
		assertPanics(t, func() { srv.RegisterOnShutdown(nil) })
	})
}

func TestServer_Close(t *testing.T) {
	t.Parallel()

	reqStarted := make(chan struct{})
	reqCause := make(chan error, 1)
	var shutdownHookCalled atomic.Bool

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
			close(reqStarted)
			<-ctx.Done()
			reqCause <- context.Cause(ctx)
		}),
	}
	srv.RegisterOnShutdown(func() { shutdownHookCalled.Store(true) })

	ln := newPipeListener()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	c := dialServer(t, ln)
	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
	<-reqStarted

	if err := srv.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
		t.Fatalf("Serve() error = %v, want ErrServerClosed", err)
	}
	if cause := <-reqCause; !errors.Is(cause, ldap.ErrSessionClosed) {
		t.Fatalf("handler context.Cause = %v, want ErrSessionClosed", cause)
	}
	if shutdownHookCalled.Load() {
		t.Fatal("RegisterOnShutdown callback was called by Close")
	}
	if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadMessage after Close error = %v, want io.EOF", err)
	}
}

func writeCertFiles(t *testing.T, cert tls.Certificate) (string, string) {
	t.Helper()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() error = %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}
	return certFile, keyFile
}

type preHandshakenTLSConn struct {
	net.Conn
}

func (preHandshakenTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{HandshakeComplete: true}
}

type wrappedListener struct {
	net.Listener
	accept func() (net.Conn, error)
}

func (l *wrappedListener) Accept() (net.Conn, error) { return l.accept() }

func TestDefaultLimits(t *testing.T) {
	t.Parallel()

	anon := ldap.DefaultLimits(nil)
	if anon.MaxMessageSize <= 0 || anon.MaxPending <= 0 {
		t.Fatalf("anonymous DefaultLimits sizes must be positive: %+v", anon)
	}
	if anon.IdleTimeout != 0 {
		t.Fatalf("anonymous DefaultLimits.IdleTimeout = %v, want 0 (disabled)", anon.IdleTimeout)
	}
	if anon.ReadTimeout <= 0 || anon.WriteTimeout <= 0 {
		t.Fatalf("anonymous DefaultLimits read/write timeouts must be positive: %+v", anon)
	}

	authLimits := make(chan ldap.Limits, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			sess.SetAuthzID(ldap.DNAuthzID(ldap.MustParseDN("cn=alice")))
			authLimits <- ldap.DefaultLimits(sess)
			_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))

	roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte("pw")}},
	})

	auth := <-authLimits
	if auth.MaxMessageSize <= anon.MaxMessageSize {
		t.Errorf("authenticated MaxMessageSize = %d, want > anonymous %d", auth.MaxMessageSize, anon.MaxMessageSize)
	}
	if auth.MaxPending <= anon.MaxPending {
		t.Errorf("authenticated MaxPending = %d, want > anonymous %d", auth.MaxPending, anon.MaxPending)
	}
	if auth.IdleTimeout != 0 {
		t.Errorf("authenticated IdleTimeout = %v, want 0", auth.IdleTimeout)
	}
}

func TestLimits_ZeroSelectsDefault(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		srv := &ldap.Server{
			// Returning zero Limits must fall back to DefaultLimits (positive ReadTimeout).
			SessionLimits: func(*ldap.ServerSession) ldap.Limits { return ldap.Limits{} },
		}
		ln := startServer(t, srv)
		raw := ln.dial(t)
		defer raw.Close()

		go func() { _, _ = raw.Write([]byte{0x30, 0x0c, 0x02, 0x01}) }()
		assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultUnavailable)
	})
}

func TestLimits_MaxMessageSize(t *testing.T) {
	t.Parallel()

	largeDel := ldap.Message{
		ID: 2,
		Op: &ldap.DelRequest{Entry: "cn=this-dn-exceeds-sixteen-bytes,dc=example,dc=com"},
	}

	tests := map[string]struct {
		limit          int
		wantDisconnect bool
	}{
		"PositiveDisconnects": {limit: 16, wantDisconnect: true},
		"NegativeDisables":    {limit: -1, wantDisconnect: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{MaxMessageSize: tc.limit}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			if tc.wantDisconnect {
				// Write asynchronously because net.Pipe is unbuffered and the server
				// rejects the header before reading the body.
				go func() { _ = c.WriteMessage(largeDel) }()
				assertDisconnectNotice(t, c, ldap.ResultProtocolError)
				return
			}
			roundTrip(t, c, largeDel)
		})
	}
}

func TestLimits_MaxPending(t *testing.T) {
	t.Parallel()

	t.Run("PositiveEnforcesAndExcludesSynchronous", func(t *testing.T) {
		t.Parallel()

		started := make(chan ldap.MessageID, 4)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			SessionLimits: func(*ldap.ServerSession) ldap.Limits {
				return ldap.Limits{MaxPending: 1}
			},
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch op := msg.Op.(type) {
				case *ldap.SearchRequest:
					started <- msg.ID
					<-ctx.Done()
				case *ldap.AbandonRequest:
					sess.Abandon(op.MessageID)
					_ = sess.WaitHandlers(ctx)
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		// Fill the single pending slot.
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started

		// Synchronous Abandon does not count toward MaxPending and frees the slot.
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})

		// Refill the slot, then exceed MaxPending.
		mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started

		mustWrite(t, c, ldap.Message{ID: 4, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		assertDisconnectNotice(t, c, ldap.ResultUnavailable)
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()

		const count = 3
		started := make(chan struct{}, count)
		release := make(chan struct{})
		srv := &ldap.Server{
			SessionLimits: func(*ldap.ServerSession) ldap.Limits {
				return ldap.Limits{MaxPending: -1}
			},
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				started <- struct{}{}
				<-release
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))

		for i := range count {
			mustWrite(t, c, ldap.Message{ID: ldap.MessageID(i + 1), Op: &ldap.DelRequest{Entry: "cn=x"}})
		}
		for range count {
			<-started
		}
		close(release)
		for range count {
			mustRead(t, c)
		}
	})
}

func TestLimits_IdleTimeout(t *testing.T) {
	t.Parallel()

	t.Run("DisconnectsWhenIdle", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{IdleTimeout: 5 * time.Second}
				},
			}
			c := dialServer(t, startServer(t, srv))
			assertDisconnectNotice(t, c, ldap.ResultUnavailable)
		})
	})

	t.Run("NotIdleWhileInFlightThenTimesOut", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})

			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{IdleTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					close(started)
					<-release
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-started

			// Hold the request open longer than IdleTimeout; session must stay alive.
			time.Sleep(10 * time.Second)
			close(release)

			resp := mustRead(t, c)
			if resp.ID != 1 {
				t.Fatalf("response ID = %d, want 1", resp.ID)
			}

			// Once no requests are in flight, IdleTimeout must fire.
			assertDisconnectNotice(t, c, ldap.ResultUnavailable)
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{IdleTimeout: -1}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			time.Sleep(time.Hour)
			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		})
	})
}

func TestLimits_ReadTimeout(t *testing.T) {
	t.Parallel()

	t.Run("PositiveDisconnects", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{
						IdleTimeout: -1,
						ReadTimeout: 5 * time.Second,
					}
				},
			}
			ln := startServer(t, srv)
			raw := ln.dial(t)
			defer raw.Close()

			// Send only the first few bytes of a message, then stall.
			go func() { _, _ = raw.Write([]byte{0x30, 0x0c, 0x02, 0x01}) }()
			assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultUnavailable)
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{
						IdleTimeout: -1,
						ReadTimeout: -1,
					}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			ln := startServer(t, srv)
			raw := ln.dial(t)
			defer raw.Close()

			// DelRequest{Entry: "cn=a"} with ID 4.
			part1 := []byte{0x30, 0x09, 0x02, 0x01}
			part2 := []byte{0x04, 0x4a, 0x04, 'c', 'n', '=', 'a'}
			go func() {
				_, _ = raw.Write(part1)
				time.Sleep(time.Minute) // exceeds DefaultLimits.ReadTimeout
				_, _ = raw.Write(part2)
			}()

			resp := mustRead(t, ldap.NewConn(raw))
			if resp.ID != 4 {
				t.Fatalf("response ID = %d, want 4", resp.ID)
			}
		})
	})
}

func TestLimits_WriteTimeout(t *testing.T) {
	t.Parallel()

	t.Run("PositiveFailsWrite", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			writeErrCh := make(chan error, 1)
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{WriteTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					writeErrCh <- w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			// Write a request, then never read the response so net.Pipe Write blocks.
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

			if err := <-writeErrCh; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("WriteResponse() error = %v, want os.ErrDeadlineExceeded", err)
			}
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			writeErrCh := make(chan error, 1)
			srv := &ldap.Server{
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{WriteTimeout: -1}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					writeErrCh <- w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			// Stall reading longer than DefaultLimits.WriteTimeout.
			time.Sleep(time.Minute)
			mustRead(t, c)

			if err := <-writeErrCh; err != nil {
				t.Fatalf("WriteResponse() error = %v, want nil", err)
			}
		})
	})
}

func TestResponseWriter_WriteResponse(t *testing.T) {
	t.Parallel()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.ID {
			case 1:
				close(firstStarted)
				<-releaseFirst
				_ = w.WriteResponse(&ldap.CompareResponse{Code: ldap.ResultCompareTrue})
			case 2:
				<-firstStarted
				_ = w.WriteResponse(
					&ldap.DelResponse{Code: ldap.ResultSuccess},
					ldap.Control{Type: "1.2.3.4", Value: []byte("ok")},
				)
				close(releaseFirst)
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
	})
	mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=b"}})

	// Response 2 must arrive before response 1 (proving concurrent dispatch).
	respA := mustRead(t, c)
	wantA := ldap.Message{
		ID:       2,
		Op:       &ldap.DelResponse{Code: ldap.ResultSuccess},
		Controls: []ldap.Control{{Type: "1.2.3.4", Value: []byte("ok")}},
	}
	if !reflect.DeepEqual(respA, wantA) {
		t.Fatalf("first response:\ngot:  %#v\nwant: %#v", respA, wantA)
	}

	respB := mustRead(t, c)
	wantB := ldap.Message{
		ID: 1,
		Op: &ldap.CompareResponse{Code: ldap.ResultCompareTrue},
	}
	if !reflect.DeepEqual(respB, wantB) {
		t.Fatalf("second response:\ngot:  %#v\nwant: %#v", respB, wantB)
	}

	t.Run("BlocksAfterFinalResponse", func(t *testing.T) {
		t.Parallel()

		type results struct {
			entryAfterFinal error
			doneAfterFinal  error
			notifyAfter     error
		}
		resCh := make(chan results, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				if err := w.WriteResponse(&ldap.SearchResultEntry{ObjectName: "cn=a"}); err != nil {
					t.Errorf("WriteResponse(entry) error = %v", err)
				}
				if err := w.WriteResponse(&ldap.SearchResultReference{URIs: []ldap.URI{"ldap://example.com"}}); err != nil {
					t.Errorf("WriteResponse(ref) error = %v", err)
				}
				if err := w.WriteResponse(&ldap.IntermediateResponse{Name: "1.2.3.4"}); err != nil {
					t.Errorf("WriteResponse(intermediate) error = %v", err)
				}
				if err := w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess}); err != nil {
					t.Errorf("WriteResponse(done) error = %v", err)
				}
				resCh <- results{
					entryAfterFinal: w.WriteResponse(&ldap.SearchResultEntry{ObjectName: "cn=late"}),
					doneAfterFinal:  w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess}),
					notifyAfter:     ldap.SessionFromContext(ctx).Notify(&ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: "1.2.3.5"}),
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})

		if _, ok := mustRead(t, c).Op.(*ldap.SearchResultEntry); !ok {
			t.Fatal("expected SearchResultEntry")
		}
		if _, ok := mustRead(t, c).Op.(*ldap.SearchResultReference); !ok {
			t.Fatal("expected SearchResultReference")
		}
		if _, ok := mustRead(t, c).Op.(*ldap.IntermediateResponse); !ok {
			t.Fatal("expected IntermediateResponse")
		}
		if _, ok := mustRead(t, c).Op.(*ldap.SearchResultDone); !ok {
			t.Fatal("expected SearchResultDone")
		}
		notif := mustRead(t, c)
		if er, ok := notif.Op.(*ldap.ExtendedResponse); !ok || notif.ID != 0 || er.Name != "1.2.3.5" {
			t.Fatalf("notification = %#v, want unsolicited ExtendedResponse(1.2.3.5)", notif)
		}

		res := <-resCh
		if res.entryAfterFinal == nil {
			t.Error("WriteResponse(entry) after final response succeeded, want error")
		}
		if res.doneAfterFinal == nil {
			t.Error("WriteResponse(done) after final response succeeded, want error")
		}
		if res.notifyAfter != nil {
			t.Errorf("Notify after final response error = %v, want nil", res.notifyAfter)
		}
	})

	t.Run("EncodeErrorAllowsFallbackFinalResponse", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan [2]error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				// Non-nil empty Referral violates SIZE (1..MAX) during BER encoding.
				encErr := w.WriteResponse(&ldap.DelResponse{
					Code:     ldap.ResultReferral,
					Referral: []ldap.URI{},
				})
				fallbackErr := w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultOther})
				errCh <- [2]error{encErr, fallbackErr}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		resp := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultOther {
			t.Fatalf("response = %#v, want DelResponse(ResultOther)", resp.Op)
		}
		errs := <-errCh
		if _, ok := errors.AsType[*ldap.EncodeError](errs[0]); !ok {
			t.Fatalf("first WriteResponse error = %v, want *EncodeError", errs[0])
		}
		if errs[1] != nil {
			t.Fatalf("fallback WriteResponse error = %v, want nil", errs[1])
		}
	})
}

func TestServerSession_Abandon(t *testing.T) {
	t.Parallel()

	t.Run("CancelsAndDropsWrite", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		abandonedCause := make(chan error, 1)
		writeErrCh := make(chan error, 1)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch op := msg.Op.(type) {
				case *ldap.SearchRequest:
					close(started)
					<-ctx.Done()
					abandonedCause <- context.Cause(ctx)
					writeErrCh <- w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
				case *ldap.AbandonRequest:
					sess.Abandon(op.MessageID)
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started

		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})
		if cause := <-abandonedCause; !errors.Is(cause, ldap.ErrRequestAbandoned) {
			t.Fatalf("context.Cause(ctx) = %v, want ErrRequestAbandoned", cause)
		}
		if err := <-writeErrCh; !errors.Is(err, ldap.ErrRequestAbandoned) {
			t.Fatalf("WriteResponse after abandon = %v, want ErrRequestAbandoned", err)
		}
	})

	t.Run("UnknownAndSynchronousIgnored", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				sess.Abandon(999)
				sess.Abandon(msg.ID)
				if err := w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess}); err != nil {
					t.Errorf("WriteResponse(Bind) after Abandon error = %v", err)
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		})
	})

	t.Run("AbandonAllCancelsInFlight", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{}, 2)
		causes := make(chan error, 2)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					started <- struct{}{}
					<-ctx.Done()
					causes <- context.Cause(ctx)
				case *ldap.BindRequest:
					sess.AbandonAll()
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started
		<-started

		roundTrip(t, c, ldap.Message{
			ID: 3,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		})
		for range 2 {
			if cause := <-causes; !errors.Is(cause, ldap.ErrRequestAbandoned) {
				t.Fatalf("context.Cause(ctx) after AbandonAll = %v, want ErrRequestAbandoned", cause)
			}
		}
	})
}

func TestServerSession_Cancel(t *testing.T) {
	t.Parallel()

	assertResultCode := func(t *testing.T, err error, want ldap.ResultCode) {
		t.Helper()
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != want {
			t.Fatalf("Cancel() error = %#v, want *ldap.Error with %v", err, want)
		}
	}

	t.Run("Success", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		causeCh := make(chan error, 1)
		cancelErrCh := make(chan error, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(started)
					<-ctx.Done()
					causeCh <- context.Cause(ctx)
					// Non-final writes remain permitted before the final response.
					if err := w.WriteResponse(&ldap.SearchResultEntry{ObjectName: "cn=partial"}); err != nil {
						t.Errorf("WriteResponse(entry) during cancel error = %v", err)
					}
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultCanceled})
				case *ldap.ExtendedRequest:
					err := ldap.SessionFromContext(ctx).Cancel(ctx, 1)
					cancelErrCh <- err
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

		// Expect partial entry, SearchResultDone(canceled), and Cancel response.
		var gotDone, gotCancel bool
		for range 3 {
			msg := mustRead(t, c)
			switch op := msg.Op.(type) {
			case *ldap.SearchResultEntry:
			case *ldap.SearchResultDone:
				gotDone = op.Code == ldap.ResultCanceled
			case *ldap.ExtendedResponse:
				gotCancel = msg.ID == 2 && op.Code == ldap.ResultSuccess
			default:
				t.Fatalf("unexpected message %#v", msg)
			}
		}
		if !gotDone || !gotCancel {
			t.Fatalf("gotDone=%v gotCancel=%v, want both true", gotDone, gotCancel)
		}
		if cause := <-causeCh; !errors.Is(cause, ldap.ErrRequestCanceled) {
			t.Fatalf("target context.Cause = %v, want ErrRequestCanceled", cause)
		}
		if err := <-cancelErrCh; err != nil {
			t.Fatalf("Cancel() error = %v, want nil", err)
		}
	})

	t.Run("TooLate", func(t *testing.T) {
		t.Parallel()

		for name, writeResp := range map[string]bool{
			"RespondedSuccess": true,
			"NoFinalResponse":  false,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				synctest.Test(t, func(t *testing.T) {
					started := make(chan struct{})
					release := make(chan struct{})
					cancelErrCh := make(chan error, 1)

					srv := &ldap.Server{
						Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
							switch msg.Op.(type) {
							case *ldap.DelRequest:
								close(started)
								<-release
								if writeResp {
									_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
								}
							case *ldap.ExtendedRequest:
								cancelErrCh <- ldap.SessionFromContext(ctx).Cancel(ctx, 1)
								_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultTooLate})
							}
						}),
					}
					c := dialServer(t, startServer(t, srv))

					mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
					<-started
					mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
					// Wait until Cancel is blocked waiting on request 1.
					synctest.Wait()
					close(release)

					reads := 1
					if writeResp {
						reads = 2
					}
					for range reads {
						mustRead(t, c)
					}
					assertResultCode(t, <-cancelErrCh, ldap.ResultTooLate)
				})
			})
		}
	})

	t.Run("NoSuchOperation", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 2)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				if _, ok := msg.Op.(*ldap.BindRequest); ok {
					// Synchronous operations are not in inflight.
					errCh <- sess.Cancel(ctx, msg.ID)
					errCh <- sess.Cancel(ctx, 999)
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		assertResultCode(t, <-errCh, ldap.ResultNoSuchOperation)
		assertResultCode(t, <-errCh, ldap.ResultNoSuchOperation)
	})

	t.Run("CannotCancelSelfAndOtherCancel", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		cancelStarted := make(chan struct{})
		releaseSearch := make(chan struct{})
		selfErrCh := make(chan error, 1)
		otherErrCh := make(chan error, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.ID {
				case 1:
					close(searchStarted)
					<-releaseSearch
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultCanceled})
				case 2:
					// Attempt to cancel self first, then block canceling ID 1.
					selfErrCh <- sess.Cancel(ctx, 2)
					close(cancelStarted)
					_ = sess.Cancel(ctx, 1)
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
				case 3:
					otherErrCh <- sess.Cancel(ctx, 2)
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultCannotCancel})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-searchStarted
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
		<-cancelStarted
		mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

		if resp := mustRead(t, c); resp.ID != 3 {
			t.Fatalf("response ID = %d, want 3", resp.ID)
		}
		assertResultCode(t, <-selfErrCh, ldap.ResultCannotCancel)
		assertResultCode(t, <-otherErrCh, ldap.ResultCannotCancel)

		close(releaseSearch)
		for range 2 {
			mustRead(t, c)
		}
	})

	t.Run("AbandonInteraction", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			searchStarted := make(chan struct{})
			cancelStarted := make(chan struct{})
			releaseSearch := make(chan struct{})
			defer close(releaseSearch)
			cancelCtxDone := make(chan error, 1)
			cancelErrCh := make(chan error, 1)

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.ID {
					case 1:
						close(searchStarted)
						<-releaseSearch
					case 2:
						close(cancelStarted)
						err := sess.Cancel(ctx, 1)
						cancelCtxDone <- ctx.Err()
						cancelErrCh <- err
						_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultTooLate})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-searchStarted
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
			<-cancelStarted
			synctest.Wait()

			// Abandoning Cancel itself must be ignored per RFC 3909.
			mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.AbandonRequest{MessageID: 2}})
			synctest.Wait()

			// Abandoning the target unblocks Cancel with ResultTooLate.
			mustWrite(t, c, ldap.Message{ID: 4, Op: &ldap.AbandonRequest{MessageID: 1}})
			if resp := mustRead(t, c); resp.ID != 2 {
				t.Fatalf("response ID = %d, want 2", resp.ID)
			}
			if err := <-cancelCtxDone; err != nil {
				t.Errorf("Cancel handler ctx.Err() = %v, want nil (Cancel must not be abandoned)", err)
			}
			assertResultCode(t, <-cancelErrCh, ldap.ResultTooLate)
		})
	})

	t.Run("BindAbandonAllWhileCanceling", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			searchStarted := make(chan struct{})
			cancelStarted := make(chan struct{})
			releaseSearch := make(chan struct{})
			released := false
			release := func() {
				if !released {
					released = true
					close(releaseSearch)
				}
			}
			defer release()
			cancelCtxDone := make(chan error, 1)
			cancelErrCh := make(chan error, 1)

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.Op.(type) {
					case *ldap.SearchRequest:
						close(searchStarted)
						<-releaseSearch
					case *ldap.ExtendedRequest:
						close(cancelStarted)
						err := sess.Cancel(ctx, 1)
						cancelCtxDone <- ctx.Err()
						cancelErrCh <- err
						_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultTooLate})
					case *ldap.BindRequest:
						_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-searchStarted
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
			<-cancelStarted
			synctest.Wait()

			// Bind triggers AbandonAll + WaitHandlers in ProtocolDefaults: target 1
			// is abandoned (unblocking Cancel 2 immediately even before target 1
			// returns), while Cancel 2 itself is not abandoned and sends its response.
			mustWrite(t, c, ldap.Message{
				ID: 3,
				Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			})

			cancelResp := mustRead(t, c)
			if er, ok := cancelResp.Op.(*ldap.ExtendedResponse); !ok || cancelResp.ID != 2 || er.Code != ldap.ResultTooLate {
				t.Fatalf("cancel response = %#v, want ID 2 ExtendedResponse(tooLate)", cancelResp)
			}
			if err := <-cancelCtxDone; err != nil {
				t.Errorf("Cancel handler ctx.Err() = %v, want nil (Cancel must not be abandoned)", err)
			}
			assertResultCode(t, <-cancelErrCh, ldap.ResultTooLate)

			// Release target 1 so Bind's WaitHandlers completes.
			release()
			bindResp := mustRead(t, c)
			if br, ok := bindResp.Op.(*ldap.BindResponse); !ok || bindResp.ID != 3 || br.Code != ldap.ResultSuccess {
				t.Fatalf("bind response = %#v, want ID 3 BindResponse(success)", bindResp)
			}
		})
	})

	t.Run("DuplicateCancel", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			firstErrCh := make(chan error, 1)
			secondErrCh := make(chan error, 1)

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.ID {
					case 1:
						close(started)
						<-release
						_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultCanceled})
					case 2:
						firstErrCh <- sess.Cancel(ctx, 1)
						_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
					case 3:
						secondErrCh <- sess.Cancel(ctx, 1)
						_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultTooLate})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
			synctest.Wait()
			mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
			if resp := mustRead(t, c); resp.ID != 3 {
				t.Fatalf("response ID = %d, want 3", resp.ID)
			}
			assertResultCode(t, <-secondErrCh, ldap.ResultTooLate)

			close(release)
			for range 2 {
				mustRead(t, c)
			}
			if err := <-firstErrCh; err != nil {
				t.Fatalf("first Cancel() error = %v, want nil", err)
			}
		})
	})

	t.Run("ContextAndSessionClose", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			defer close(release)
			expiredErrCh := make(chan error, 1)
			timeoutErrCh := make(chan error, 1)
			waitingCloseErrCh := make(chan error, 1)
			sessCh := make(chan *ldap.ServerSession, 1)

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.ID {
					case 1, 3:
						started <- struct{}{}
						<-release
					case 2:
						canceledCtx, cancel := context.WithCancel(ctx)
						cancel()
						// Already-canceled caller ctx must not touch target.
						expiredErrCh <- sess.Cancel(canceledCtx, 1)

						shortCtx, shortCancel := context.WithTimeout(ctx, time.Second)
						defer shortCancel()
						timeoutErrCh <- sess.Cancel(shortCtx, 1)
					case 4:
						// Wait with a non-cancelable context so only session close unblocks Cancel.
						waitingCloseErrCh <- sess.Cancel(context.WithoutCancel(ctx), 3)
					}
				}),
				SessionContext: func(ctx context.Context, s *ldap.ServerSession) context.Context {
					sessCh <- s
					return ctx
				},
			}
			c := dialServer(t, startServer(t, srv))
			sess := <-sessCh

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

			if err := <-expiredErrCh; !errors.Is(err, context.Canceled) {
				t.Fatalf("Cancel(canceledCtx) = %v, want context.Canceled", err)
			}
			if err := <-timeoutErrCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Cancel(shortCtx) = %v, want context.DeadlineExceeded", err)
			}

			mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-started
			mustWrite(t, c, ldap.Message{ID: 4, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})
			synctest.Wait()

			// Closing the session unblocks a waiting Cancel with ErrSessionClosed.
			_ = sess.Close()
			if err := <-waitingCloseErrCh; !errors.Is(err, ldap.ErrSessionClosed) {
				t.Fatalf("Cancel(during close) = %v, want ErrSessionClosed", err)
			}
			if err := sess.Cancel(t.Context(), 3); !errors.Is(err, ldap.ErrSessionClosed) {
				t.Fatalf("Cancel(after close) = %v, want ErrSessionClosed", err)
			}
		})
	})

	t.Run("EncodeErrorRollback", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		cancelErrCh := make(chan error, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				switch msg.Op.(type) {
				case *ldap.DelRequest:
					close(started)
					<-ctx.Done()
					// Invalid empty Referral and typed-nil responses trigger *EncodeError;
					// rollback must preserve canceling state for the fallback write.
					if err := w.WriteResponse((*ldap.DelResponse)(nil)); err == nil {
						t.Error("typed-nil WriteResponse error = nil, want *EncodeError")
					} else if _, ok := errors.AsType[*ldap.EncodeError](err); !ok {
						t.Errorf("typed-nil WriteResponse error = %T, want *EncodeError", err)
					}
					if err := w.WriteResponse(&ldap.DelResponse{
						Code: ldap.ResultReferral, Referral: []ldap.URI{},
					}); err == nil {
						t.Error("invalid WriteResponse error = nil, want *EncodeError")
					}
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultCanceled})
				case *ldap.ExtendedRequest:
					cancelErrCh <- ldap.SessionFromContext(ctx).Cancel(ctx, 1)
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		<-started
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

		for range 2 {
			mustRead(t, c)
		}
		if err := <-cancelErrCh; err != nil {
			t.Fatalf("Cancel() after EncodeError fallback to ResultCanceled = %v, want nil", err)
		}
	})
}

func TestServerSession_WaitHandlers(t *testing.T) {
	t.Parallel()

	t.Run("IdleReturnsNil", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 1)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				errCh <- ldap.SessionFromContext(ctx).WaitHandlers(ctx)
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		if err := <-errCh; err != nil {
			t.Fatalf("WaitHandlers() while idle = %v, want nil", err)
		}
	})

	t.Run("WaitsForInFlight", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		inFlightBefore := make(chan int, 1)
		inFlightAfter := make(chan int, 1)
		errCh := make(chan error, 1)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					<-ctx.Done()
				case *ldap.BindRequest:
					inFlightBefore <- sess.InFlight()
					sess.AbandonAll()
					errCh <- sess.WaitHandlers(ctx)
					inFlightAfter <- sess.InFlight()
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-searchStarted

		roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})
		if err := <-errCh; err != nil {
			t.Fatalf("WaitHandlers() error = %v", err)
		}
		if before, after := <-inFlightBefore, <-inFlightAfter; before != 1 || after != 0 {
			t.Fatalf("InFlight before/after = (%d, %d), want (1, 0)", before, after)
		}
	})

	t.Run("ContextDeadlineExceeded", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			searchStarted := make(chan struct{})
			releaseSearch := make(chan struct{})
			errCh := make(chan error, 1)

			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.Op.(type) {
					case *ldap.SearchRequest:
						close(searchStarted)
						<-releaseSearch
					case *ldap.BindRequest:
						shortCtx, cancel := context.WithTimeout(ctx, time.Second)
						defer cancel()
						errCh <- sess.WaitHandlers(shortCtx)
						_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))
			defer close(releaseSearch)

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-searchStarted

			roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})
			if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("WaitHandlers(shortCtx) = %v, want DeadlineExceeded", err)
			}
		})
	})

	t.Run("SessionClosed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			searchStarted := make(chan struct{})
			releaseSearch := make(chan struct{})
			waitErrCh := make(chan error, 1)
			sessCh := make(chan *ldap.ServerSession, 1)

			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.Op.(type) {
					case *ldap.SearchRequest:
						close(searchStarted)
						<-releaseSearch
					case *ldap.BindRequest:
						sessCh <- sess
						waitErrCh <- sess.WaitHandlers(t.Context()) //nolint:contextcheck // Use t.Context so session close unblocks WaitHandlers rather than request cancellation.
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))
			defer close(releaseSearch)

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
			<-searchStarted

			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})
			sess := <-sessCh
			synctest.Wait()
			_ = sess.Close()

			if err := <-waitErrCh; !errors.Is(err, ldap.ErrSessionClosed) {
				t.Fatalf("WaitHandlers() on closed session = %v, want ErrSessionClosed", err)
			}
		})
	})
}

func TestServerSession_UpgradeAfterResponse(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}

	tlsModes := map[string]func(ctx context.Context, nc net.Conn) (net.Conn, error){
		"AutoHandshake": func(_ context.Context, nc net.Conn) (net.Conn, error) {
			return tls.Server(nc, serverTLS.Clone()), nil
		},
		"PreHandshaken": func(ctx context.Context, nc net.Conn) (net.Conn, error) {
			tc := tls.Server(nc, serverTLS.Clone())
			return tc, tc.HandshakeContext(ctx)
		},
	}

	for name, fn := range tlsModes {
		t.Run("TLS/"+name, func(t *testing.T) {
			t.Parallel()

			tlsActiveCh := make(chan bool, 1)
			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch msg.Op.(type) {
					case *ldap.ExtendedRequest:
						if _, active := sess.TLSConnectionState(); active {
							t.Error("TLS should not be active before UpgradeAfterResponse")
						}
						sess.UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
							return fn(ctx, nc)
						})
						if err := w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess}); err != nil {
							t.Errorf("WriteResponse(StartTLS) error = %v", err)
						}
					case *ldap.DelRequest:
						_, active := sess.TLSConnectionState()
						tlsActiveCh <- active
						_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})
			upgradeClientTLS(t, c)

			roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=after"}})
			if !<-tlsActiveCh {
				t.Fatal("TLSConnectionState was false after UpgradeAfterResponse")
			}
		})
	}

	sentinel := errors.New("upgrade failed")
	failCases := map[string]struct {
		fn      func(net.Conn) (net.Conn, error)
		wantErr error
	}{
		"ErrorReturned": {
			fn:      func(net.Conn) (net.Conn, error) { return nil, sentinel },
			wantErr: sentinel,
		},
		"NilConnReturned": {
			fn: func(net.Conn) (net.Conn, error) { return nil, nil }, //nolint:nilnil // Tests UpgradeAfterResponse rejecting (nil, nil).
		},
	}
	for name, tc := range failCases {
		t.Run("FailureClosesSession/"+name, func(t *testing.T) {
			t.Parallel()

			errCh := make(chan error, 1)
			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				ErrorLog:                slog.New(slog.DiscardHandler),
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, tc.fn)
					errCh <- w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})
			if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
				t.Fatalf("ReadMessage after failed upgrade error = %v, want io.EOF", err)
			}

			err := <-errCh
			if err == nil {
				t.Fatal("WriteResponse() = nil, want upgrade error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("WriteResponse() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("FailureClosesSession/HandshakeTimeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			errCh := make(chan error, 1)
			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				ErrorLog:                slog.New(slog.DiscardHandler),
				SessionLimits: func(*ldap.ServerSession) ldap.Limits {
					return ldap.Limits{ReadTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
						return tls.Server(nc, serverTLS.Clone()), nil
					})
					errCh <- w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})

			// Stall without initiating TLS handshake; upgrade must time out and close session.
			if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
				t.Fatalf("ReadMessage after handshake timeout = %v, want io.EOF", err)
			}
			if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("WriteResponse() error = %v, want DeadlineExceeded", err)
			}
		})
	})

	t.Run("ClosedSessionIsNoOp", func(t *testing.T) {
		t.Parallel()

		done := make(chan struct{})
		var called atomic.Bool
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				_ = sess.Close()
				sess.UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					called.Store(true)
					return nc, nil
				})
				close(done)
			}),
		}
		c := dialServer(t, startServer(t, srv))
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		<-done
		if called.Load() {
			t.Fatal("upgrade callback called on closed session")
		}
	})

	t.Run("MisusePanics", func(t *testing.T) {
		t.Parallel()

		noop := func(nc net.Conn) (net.Conn, error) { return nc, nil }
		otherSessCh := make(chan *ldap.ServerSession, 1)
		unbindDone := make(chan struct{})

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.BindRequest:
					if msg.ID == 1 {
						otherSessCh <- sess
						_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
						return
					}
					assertPanics(t, func() { sess.UpgradeAfterResponse(ctx, nil) })
					assertPanics(t, func() { sess.UpgradeAfterResponse(t.Context(), noop) }) //nolint:contextcheck // Tests non-request context rejection.
					other := <-otherSessCh
					assertPanics(t, func() { other.UpgradeAfterResponse(ctx, noop) })
					sess.UpgradeAfterResponse(ctx, noop)
					assertPanics(t, func() { sess.UpgradeAfterResponse(ctx, noop) }) // duplicate
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultInvalidCredentials})
					assertPanics(t, func() { sess.UpgradeAfterResponse(ctx, noop) }) // after response written
				case *ldap.SearchRequest:
					assertPanics(t, func() { sess.UpgradeAfterResponse(ctx, noop) }) // async request
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
				case *ldap.UnbindRequest:
					assertPanics(t, func() { sess.UpgradeAfterResponse(ctx, noop) }) // no-response op
					close(unbindDone)
				}
			}),
		}
		ln := startServer(t, srv)
		cOther := dialServer(t, ln)
		roundTrip(t, cOther, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		c := dialServer(t, ln)
		roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})
		roundTrip(t, c, ldap.Message{ID: 3, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "objectClass"}}})
		mustWrite(t, c, ldap.Message{ID: 4, Op: &ldap.UnbindRequest{}})
		<-unbindDone
	})

	t.Run("AsyncHandlerPanicsDuringSyncHandler", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		syncEntered := make(chan struct{})
		releaseSync := make(chan struct{})

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					<-syncEntered
					assertPanics(t, func() {
						ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
							return nc, nil
						})
					})
					close(releaseSync)
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
				case *ldap.AbandonRequest:
					close(syncEntered)
					<-releaseSync
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "objectClass"}}})
		<-searchStarted
		// Abandon targets a non-existent ID so the Search stays alive while Abandon runs in phaseSync.
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 999}})

		resp := mustRead(t, c)
		if done, ok := resp.Op.(*ldap.SearchResultDone); !ok || done.Code != ldap.ResultSuccess {
			t.Fatalf("SearchResultDone = %#v, want ResultSuccess", resp.Op)
		}
	})
}

func TestServerSession_Notify(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			if err := sess.Notify(
				&ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: "1.2.3.4"},
				ldap.Control{Type: "1.2.3.5"},
			); err != nil {
				t.Errorf("Notify() error = %v", err)
			}
			_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
	notif := mustRead(t, c)
	want := ldap.Message{
		ID:       0,
		Op:       &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: "1.2.3.4"},
		Controls: []ldap.Control{{Type: "1.2.3.5"}},
	}
	if !reflect.DeepEqual(notif, want) {
		t.Fatalf("Notify message:\ngot:  %#v\nwant: %#v", notif, want)
	}
	mustRead(t, c)
}

func TestServerSession_Disconnect(t *testing.T) {
	t.Parallel()

	postCloseErrs := make(chan [3]error, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			if err := sess.Disconnect(ldap.ResultUnavailable, "maintenance"); err != nil {
				t.Errorf("Disconnect() error = %v", err)
			}
			postCloseErrs <- [3]error{
				sess.Disconnect(ldap.ResultUnavailable, "again"),
				w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess}),
				sess.Notify(&ldap.ExtendedResponse{Code: ldap.ResultSuccess}),
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=y"}})
	assertDisconnectNotice(t, c, ldap.ResultUnavailable)

	errs := <-postCloseErrs
	names := [3]string{"Disconnect", "WriteResponse", "Notify"}
	for i, err := range errs {
		if !errors.Is(err, ldap.ErrSessionClosed) {
			t.Errorf("%s after Disconnect = %v, want ErrSessionClosed", names[i], err)
		}
	}
}

func TestServerSession_Close(t *testing.T) {
	t.Parallel()

	errs := make(chan [2]error, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			errs <- [2]error{sess.Close(), sess.Close()}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
	if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadMessage after Close error = %v, want io.EOF", err)
	}
	got := <-errs
	if got[0] != nil || got[1] != nil {
		t.Fatalf("Close() twice = (%v, %v), want (nil, nil)", got[0], got[1])
	}
}

func TestServerSession_ProtocolErrors(t *testing.T) {
	t.Parallel()

	tests := map[string][]byte{
		"MalformedBER": {0x04, 0x03, 'f', 'o', 'o'},
		// DelRequest with message ID 0.
		"ZeroMessageID": {0x30, 0x09, 0x02, 0x01, 0x00, 0x4a, 0x04, 'c', 'n', '=', 'x'},
	}
	for name, wire := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			raw := startServer(t, &ldap.Server{}).dial(t)
			defer raw.Close()

			go func() { _, _ = raw.Write(wire) }()
			assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultProtocolError)
		})
	}

	t.Run("DuplicateInFlightMessageID", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
				close(started)
				<-ctx.Done()
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=a"}})
		<-started

		mustWrite(t, c, ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=b"}})
		assertDisconnectNotice(t, c, ldap.ResultProtocolError)
	})

	t.Run("MessageIDReuseAfterFinalResponse", func(t *testing.T) {
		t.Parallel()

		releaseFirst := make(chan struct{})
		firstExited := make(chan struct{})
		secondStarted := make(chan struct{})
		secondCause := make(chan error, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				op, ok := msg.Op.(*ldap.DelRequest)
				if !ok {
					return
				}
				switch op.Entry {
				case "cn=first":
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					<-releaseFirst
					close(firstExited)
				case "cn=second":
					close(secondStarted)
					<-ctx.Done()
					secondCause <- context.Cause(ctx)
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		resp := roundTrip(t, c, ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=first"}})
		if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
			t.Fatalf("first response = %#v, want DelResponse(ResultSuccess)", resp.Op)
		}

		// Reuse message ID 7 while the first handler goroutine has not returned yet.
		mustWrite(t, c, ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=second"}})
		<-secondStarted

		// Letting the first handler exit must not remove the second request from tracking.
		close(releaseFirst)
		<-firstExited

		mustWrite(t, c, ldap.Message{ID: 8, Op: &ldap.AbandonRequest{MessageID: 7}})
		if cause := <-secondCause; !errors.Is(cause, ldap.ErrRequestAbandoned) {
			t.Fatalf("second request cause = %v, want ErrRequestAbandoned", cause)
		}
	})
}

func TestServerSession_SASLState(t *testing.T) {
	t.Parallel()

	sessCh := make(chan *ldap.ServerSession, 1)
	srv := &ldap.Server{
		DisableProtocolDefaults: true,
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			select {
			case sessCh <- sess:
			default:
			}
			if _, ok := msg.Op.(*ldap.BindRequest); !ok {
				return
			}

			if mech, st := sess.SASLState(); mech != "" || st != nil {
				t.Errorf("initial SASLState() = (%q, %v), want (\"\", nil)", mech, st)
			}

			sess.SetSASLState("TEST", "step1")
			if mech, st := sess.SASLState(); mech != "TEST" || st != "step1" {
				t.Errorf("SASLState() after set = (%q, %v), want (\"TEST\", \"step1\")", mech, st)
			}

			// Clearing with empty mechanism or nil state clears both fields.
			sess.SetSASLState("", "ignored")
			if mech, st := sess.SASLState(); mech != "" || st != nil {
				t.Errorf("SASLState() after empty mechanism = (%q, %v), want (\"\", nil)", mech, st)
			}

			sess.SetSASLState("TEST", "step2")
			sess.SetSASLState("TEST", nil)
			if mech, st := sess.SASLState(); mech != "" || st != nil {
				t.Errorf("SASLState() after nil state = (%q, %v), want (\"\", nil)", mech, st)
			}

			// Leave state set so Close can clear it.
			sess.SetSASLState("TEST", "active")
			_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))
	roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{
			Version:        3,
			Authentication: &ldap.SASLCredentials{Mechanism: "TEST"},
		},
	})

	sess := <-sessCh
	if err := sess.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if mech, st := sess.SASLState(); mech != "" || st != nil {
		t.Fatalf("SASLState() after Close = (%q, %v), want (\"\", nil)", mech, st)
	}
	sess.SetSASLState("TEST", "after-close")
	if mech, st := sess.SASLState(); mech != "" || st != nil {
		t.Fatalf("SASLState() after SetSASLState on closed session = (%q, %v), want (\"\", nil)", mech, st)
	}
}
