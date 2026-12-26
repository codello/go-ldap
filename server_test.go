package ldap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestServer_DefaultHandler(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		op   ldap.Operation
		want ldap.Operation
	}{
		"Bind": {
			op:   &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			want: &ldap.BindResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"Search": {
			op:   &ldap.SearchRequest{Filter: &filter.Present{Attribute: "objectClass"}},
			want: &ldap.SearchResultDone{Code: ldap.ResultUnwillingToPerform},
		},
		"Modify": {
			op:   &ldap.ModifyRequest{Object: "cn=a"},
			want: &ldap.ModifyResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"Add": {
			op:   &ldap.AddRequest{Entry: "cn=a", Attributes: []ldap.Attribute{{Type: "cn", Values: [][]byte{[]byte("a")}}}},
			want: &ldap.AddResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"Del": {
			op:   &ldap.DelRequest{Entry: "cn=a"},
			want: &ldap.DelResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"ModifyDN": {
			op:   &ldap.ModifyDNRequest{Entry: "cn=a", NewRDN: "cn=b"},
			want: &ldap.ModifyDNResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"Compare": {
			op:   &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
			want: &ldap.CompareResponse{Code: ldap.ResultUnwillingToPerform},
		},
		"Extended": {
			op:   &ldap.ExtendedRequest{Name: "1.2.3.4"},
			want: &ldap.ExtendedResponse{Code: ldap.ResultProtocolError},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := dialServer(t, startServer(t, &ldap.Server{DisableProtocolDefaults: true}))

			got := roundTrip(t, c, ldap.Message{ID: 1, Op: tc.op})
			want := ldap.Message{ID: 1, Op: tc.want}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}

	t.Run("UnbindClosesSession", func(t *testing.T) {
		t.Parallel()
		c := dialServer(t, startServer(t, &ldap.Server{DisableProtocolDefaults: true}))

		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}})
		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after Unbind error = %v, want io.EOF", err)
		}
	})
}

func TestServer_Contexts(t *testing.T) {
	t.Parallel()

	t.Run("PropagationAndCloseCancellation", func(t *testing.T) {
		t.Parallel()

		type key string
		const baseKey key = "base"
		const sessKey key = "sess"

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
		select {
		case cause := <-ctxCanceled:
			if !errors.Is(cause, ldap.ErrSessionClosed) {
				t.Fatalf("context.Cause(ctx) = %v, want ErrSessionClosed", cause)
			}
		case <-time.After(time.Second):
			t.Fatal("SessionContext ctx was not canceled after session closed")
		}
	})

	t.Run("NilSessionContextClosesAndLogs", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		srv := &ldap.Server{
			ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
			SessionContext: func(context.Context, *ldap.Session) context.Context {
				return nil
			},
		}
		c := dialServer(t, startServer(t, srv))
		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after nil SessionContext error = %v, want io.EOF", err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if logBuf.Len() == 0 {
			t.Fatal("expected nil SessionContext panic to be logged to ErrorLog")
		}
	})

	t.Run("NilBaseContextPanics", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{
			BaseContext: func(net.Listener) context.Context { return nil },
		}
		ln := newPipeListener()
		assertPanics(t, func() { _ = srv.Serve(ln) })
		if !ln.isClosed() {
			t.Fatal("Serve did not close listener")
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

	var logBuf bytes.Buffer
	srv := &ldap.Server{
		ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
		Handler: ldap.HandlerFunc(func(context.Context, ldap.ResponseWriter, ldap.Message) {
			panic("boom")
		}),
	}
	c := dialServer(t, startServer(t, srv))

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
	if _, err := c.ReadMessage(); err != io.EOF {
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
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	type wrappedTLSConn struct {
		*tls.Conn
	}

	modes := map[string]func(t *testing.T, srv *ldap.Server) *ldap.Conn{
		"ServeTLS": func(t *testing.T, srv *ldap.Server) *ldap.Conn {
			t.Helper()
			srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
			tc := tls.Client(ln.Dial(), clientTLS)
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Fatalf("client HandshakeContext() error = %v", err)
			}
			c := ldap.NewConn(tc)
			t.Cleanup(func() { _ = c.Close() })
			return c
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
			tc := tls.Client(base.Dial(), clientTLS)
			if err := tc.HandshakeContext(t.Context()); err != nil {
				t.Fatalf("client HandshakeContext() error = %v", err)
			}
			c := ldap.NewConn(tc)
			t.Cleanup(func() { _ = c.Close() })
			return c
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
			var logBuf bytes.Buffer
			srv := &ldap.Server{
				TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
				ErrorLog:  slog.New(slog.NewTextHandler(&logBuf, nil)),
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{ReadTimeout: 5 * time.Second}
				},
			}
			ln := newPipeListener()
			serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

			raw := ln.Dial()
			defer raw.Close()

			var buf [1]byte
			if _, err := raw.Read(buf[:]); err != io.EOF {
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

type tempAcceptError struct{}

func (tempAcceptError) Error() string   { return "temporary accept error" }
func (tempAcceptError) Temporary() bool { return true }

func TestServer_ServeAcceptErrors(t *testing.T) {
	t.Parallel()

	t.Run("TemporaryErrorRetries", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var logBuf bytes.Buffer
			srv := &ldap.Server{
				ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}

			base := newPipeListener()
			var remaining atomic.Int32
			remaining.Store(2)
			flaky := &wrappedListener{
				Listener: base,
				accept: func() (net.Conn, error) {
					if remaining.Add(-1) >= 0 {
						return nil, fmt.Errorf("accept: %w", tempAcceptError{})
					}
					return base.Accept()
				},
			}
			serveBackground(t, srv, func() { _ = srv.Serve(flaky) })

			c := dialServer(t, base)
			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		})
	})

	t.Run("PermanentErrorReturnsAndClosesListener", func(t *testing.T) {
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
			t.Fatal("Serve() did not close listener on permanent accept error")
		}
	})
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

			// Server cannot be reused after Shutdown, and Serve closes the listener.
			ln2 := newPipeListener()
			if err := srv.Serve(ln2); !errors.Is(err, ldap.ErrServerClosed) {
				t.Fatalf("Serve() after Shutdown error = %v, want ErrServerClosed", err)
			}
			if !ln2.isClosed() {
				t.Fatal("Serve() after Shutdown did not close listener")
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
	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after Close error = %v, want io.EOF", err)
	}
}

func TestSession_ConcurrentPipeliningAndControls(t *testing.T) {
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
}

func TestSession_AuthzID(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			switch msg.Op.(type) {
			case *ldap.BindRequest:
				if !sess.AuthzID().IsAnonymous() {
					t.Errorf("initial AuthzID = %q, want anonymous", sess.AuthzID())
				}
				sess.SetAuthzID(ldap.DNAuthzID("cn=alice"))
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			case *ldap.DelRequest:
				_ = w.WriteResponse(&ldap.DelResponse{
					Code:              ldap.ResultSuccess,
					DiagnosticMessage: sess.AuthzID().String(),
				})
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte("pw")}},
	})

	got := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
	delResp, ok := got.Op.(*ldap.DelResponse)
	if !ok || delResp.DiagnosticMessage != "dn:cn=alice" {
		t.Fatalf("DelResponse = %#v, want DiagnosticMessage dn:cn=alice", got.Op)
	}
}

func TestSession_ResponseWriterErrors(t *testing.T) {
	t.Parallel()

	var savedW ldap.ResponseWriter
	nilRespErr := make(chan error, 1)
	afterReturnErr := make(chan error, 1)

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.ID {
			case 1:
				// Bind is synchronous, so ID 2 only runs after this handler returns.
				savedW = w
				nilRespErr <- w.WriteResponse(nil)
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			case 2:
				afterReturnErr <- savedW.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
	})
	if err := <-nilRespErr; err == nil {
		t.Fatal("WriteResponse(nil) = nil, want error")
	}

	roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
	if err := <-afterReturnErr; err == nil {
		t.Fatal("WriteResponse after handler return = nil, want error")
	}
}

func TestSession_Abandon(t *testing.T) {
	t.Parallel()

	t.Run("CancelsDropsWriteAndReservesID", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		abandonedCause := make(chan error, 1)
		release := make(chan struct{})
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
					<-release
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

		// Keep release open until after reading the Notice so the abandoned handler
		// cannot finish before the server checks the in-flight table.
		defer close(release)
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=dup"}})
		assertDisconnectNotice(t, c, ldap.ResultProtocolError)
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

func TestSession_WaitInFlight(t *testing.T) {
	t.Parallel()

	t.Run("IdleReturnsNil", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 1)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				errCh <- ldap.SessionFromContext(ctx).WaitInFlight(ctx)
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		if err := <-errCh; err != nil {
			t.Fatalf("WaitInFlight() while idle = %v, want nil", err)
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
					errCh <- sess.WaitInFlight(ctx)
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
			t.Fatalf("WaitInFlight() error = %v", err)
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
						errCh <- sess.WaitInFlight(shortCtx)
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
				t.Fatalf("WaitInFlight(shortCtx) = %v, want DeadlineExceeded", err)
			}
		})
	})

	t.Run("SessionClosed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			searchStarted := make(chan struct{})
			releaseSearch := make(chan struct{})
			waitErrCh := make(chan error, 1)
			sessCh := make(chan *ldap.Session, 1)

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
						waitErrCh <- sess.WaitInFlight(t.Context()) //nolint:contextcheck // Use t.Context so session close unblocks WaitInFlight rather than request cancellation.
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
				t.Fatalf("WaitInFlight() on closed session = %v, want ErrSessionClosed", err)
			}
		})
	})

	t.Run("NonSynchronousRejected", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				errCh <- ldap.SessionFromContext(ctx).WaitInFlight(ctx)
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

		if err := <-errCh; err == nil {
			t.Fatal("non-synchronous WaitInFlight() = nil, want error")
		}
	})
}

func TestSession_Upgrade(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{InsecureSkipVerify: true}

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
							t.Error("TLS should not be active before Upgrade")
						}
						if err := w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess}); err != nil {
							t.Errorf("WriteResponse(StartTLS) error = %v", err)
							return
						}
						if err := sess.Upgrade(func(nc net.Conn) (net.Conn, error) {
							return fn(ctx, nc)
						}); err != nil {
							t.Errorf("Session.Upgrade() error = %v", err)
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
			if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
				tc := tls.Client(nc, clientTLS)
				return tc, tc.HandshakeContext(t.Context())
			}); err != nil {
				t.Fatalf("client Upgrade() error = %v", err)
			}

			roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=after"}})
			if !<-tlsActiveCh {
				t.Fatal("TLSConnectionState was false after Upgrade")
			}
		})
	}

	t.Run("NonSynchronousRejected", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				errCh <- ldap.SessionFromContext(ctx).Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil })
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

		if err := <-errCh; err == nil {
			t.Fatal("non-synchronous Upgrade() = nil, want error")
		}
	})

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
			fn: func(net.Conn) (net.Conn, error) { return nil, nil }, //nolint:nilnil // Tests Upgrade rejecting (nil, nil).
		},
	}
	for name, tc := range failCases {
		t.Run("FailureClosesSession/"+name, func(t *testing.T) {
			t.Parallel()

			errCh := make(chan error, 1)
			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
					errCh <- ldap.SessionFromContext(ctx).Upgrade(tc.fn)
				}),
			}
			c := dialServer(t, startServer(t, srv))

			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})
			if _, err := c.ReadMessage(); err != io.EOF {
				t.Fatalf("ReadMessage after failed Upgrade error = %v, want io.EOF", err)
			}

			err := <-errCh
			if err == nil {
				t.Fatal("Upgrade() = nil, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Upgrade() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("FailureClosesSession/HandshakeTimeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			errCh := make(chan error, 1)
			srv := &ldap.Server{
				DisableProtocolDefaults: true,
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{ReadTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
					errCh <- ldap.SessionFromContext(ctx).Upgrade(func(nc net.Conn) (net.Conn, error) {
						return tls.Server(nc, serverTLS.Clone()), nil
					})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})

			// Stall without initiating TLS handshake; Upgrade must time out and close session.
			if _, err := c.ReadMessage(); err != io.EOF {
				t.Fatalf("ReadMessage after handshake timeout = %v, want io.EOF", err)
			}
			if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Upgrade() error = %v, want DeadlineExceeded", err)
			}
		})
	})

	t.Run("ClosedSessionReturnsErrSessionClosed", func(t *testing.T) {
		t.Parallel()

		errCh := make(chan error, 1)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				_ = sess.Close()
				errCh <- sess.Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil })
			}),
		}
		c := dialServer(t, startServer(t, srv))
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})

		if err := <-errCh; !errors.Is(err, ldap.ErrSessionClosed) {
			t.Fatalf("Upgrade() on closed session = %v, want ErrSessionClosed", err)
		}
	})

	t.Run("NilFuncPanics", func(t *testing.T) {
		t.Parallel()

		panicked := make(chan struct{})
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				assertPanics(t, func() { _ = ldap.SessionFromContext(ctx).Upgrade(nil) })
				close(panicked)
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}}})
		<-panicked
	})
}

func TestSession_NotifyDisconnectClose(t *testing.T) {
	t.Parallel()

	t.Run("Notify", func(t *testing.T) {
		t.Parallel()

		nilErrCh := make(chan error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				nilErrCh <- sess.Notify(nil)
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

		if err := <-nilErrCh; err == nil {
			t.Fatal("Notify(nil) = nil, want error")
		}
	})

	t.Run("DisconnectAndPostCloseErrors", func(t *testing.T) {
		t.Parallel()

		postCloseErrs := make(chan [3]error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				if err := sess.Disconnect(ldap.ResultUnavailable, "maintenance"); err != nil {
					t.Errorf("Disconnect() error = %v", err)
				}
				if err := sess.Close(); err != nil {
					t.Errorf("Close() after Disconnect error = %v", err)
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
	})
}

func TestSession_ProtocolErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T, raw net.Conn){
		"MalformedBER": func(t *testing.T, raw net.Conn) {
			t.Helper()
			_, _ = raw.Write(mustHex(t, "04 03 66 6f 6f"))
		},
		"ZeroMessageID": func(_ *testing.T, raw net.Conn) {
			_ = ldap.NewConn(raw).WriteMessage(ldap.Message{ID: 0, Op: &ldap.DelRequest{Entry: "cn=x"}})
		},
	}
	for name, send := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln := startServer(t, &ldap.Server{})
			raw := ln.Dial()
			defer raw.Close()

			go send(t, raw)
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
}
