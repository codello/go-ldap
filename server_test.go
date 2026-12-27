package ldap_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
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
		op   ldap.Operation
		want ldap.Response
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
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].resp, tc.want) || !reflect.DeepEqual(w.written[0].controls, []ldap.Control{ctrl}) {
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

	t.Run("UsesEmptyServeMux", func(t *testing.T) {
		t.Parallel()
		c := dialServer(t, startServer(t, &ldap.Server{}))

		got := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=a"}})
		want := ldap.Message{ID: 1, Op: &ldap.DelResponse{Code: ldap.ResultUnwillingToPerform}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %#v, want %#v", got, want)
		}
	})

	t.Run("UnbindClosesSession", func(t *testing.T) {
		t.Parallel()
		c := dialServer(t, startServer(t, &ldap.Server{}))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}})
		if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("ReadMessage after Unbind error = %v, want io.EOF", err)
		}
	})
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
			SessionContext: func(ctx context.Context, s *ldap.Session) context.Context {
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
		firstOp     ldap.Operation
		firstResp   ldap.Response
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
				SessionContext: func(ctx context.Context, s *ldap.Session) context.Context {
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
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{ReadTimeout: 5 * time.Second}
				},
			}
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

			raw := ln.Dial()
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

			raw := ln.Dial()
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

		tests := map[string]func(t *testing.T, srv *ldap.Server) error{
			"ServeAfterShutdown": func(t *testing.T, srv *ldap.Server) error {
				t.Helper()
				_ = srv.Shutdown(t.Context())
				ln := newPipeListener()
				err := srv.Serve(ln)
				if !ln.isClosed() {
					t.Error("Serve() did not close listener")
				}
				return err
			},
			"ServeAfterClose": func(t *testing.T, srv *ldap.Server) error {
				t.Helper()
				_ = srv.Close()
				ln := newPipeListener()
				err := srv.Serve(ln)
				if !ln.isClosed() {
					t.Error("Serve() did not close listener")
				}
				return err
			},
			"ServeTLS": func(t *testing.T, srv *ldap.Server) error {
				t.Helper()
				_ = srv.Shutdown(t.Context())
				return srv.ServeTLS(newPipeListener(), "", "")
			},
			"ListenAndServe": func(_ *testing.T, srv *ldap.Server) error {
				_ = srv.Close()
				return srv.ListenAndServe()
			},
			"ListenAndServeTLS": func(_ *testing.T, srv *ldap.Server) error {
				_ = srv.Close()
				return srv.ListenAndServeTLS("", "")
			},
		}
		for name, call := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if err := call(t, &ldap.Server{}); !errors.Is(err, ldap.ErrServerClosed) {
					t.Errorf("error = %v, want ErrServerClosed", err)
				}
			})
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
