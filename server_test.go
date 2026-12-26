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
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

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
			sess.SetAuthzID(ldap.DNAuthzID("cn=alice"))
			authLimits <- ldap.DefaultLimits(sess)
			_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte("pw")}},
	}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}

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
			c := dialServer(t, startServer(t, &ldap.Server{}))

			if err := c.WriteMessage(ldap.Message{ID: 1, Op: tc.op}); err != nil {
				t.Fatalf("WriteMessage() error = %v", err)
			}
			got, err := c.ReadMessage()
			if err != nil {
				t.Fatalf("ReadMessage() error = %v", err)
			}
			want := ldap.Message{ID: 1, Op: tc.want}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}

	t.Run("Unbind", func(t *testing.T) {
		t.Parallel()
		c := dialServer(t, startServer(t, &ldap.Server{}))

		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}}); err != nil {
			t.Fatalf("WriteMessage(Unbind) error = %v", err)
		}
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
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}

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

	t.Run("SessionContextPanicRecovered", func(t *testing.T) {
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
			t.Fatalf("ReadMessage after SessionContext panic error = %v, want io.EOF", err)
		}
		if !strings.Contains(logBuf.String(), "SessionContext returned a nil context") {
			t.Fatalf("ErrorLog = %q, want panic message", logBuf.String())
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

	t.Run("BuiltInBindPausesReadLoop", func(t *testing.T) {
		t.Parallel()

		bindEntered := make(chan struct{})
		releaseBind := make(chan struct{})
		var secondSeen atomic.Bool

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				switch msg.Op.(type) {
				case *ldap.BindRequest:
					close(bindEntered)
					<-releaseBind
					if secondSeen.Load() {
						t.Error("second message was dispatched while synchronous Bind was active")
					}
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				case *ldap.DelRequest:
					secondSeen.Store(true)
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage(Bind) error = %v", err)
		}
		<-bindEntered

		// net.Pipe is unbuffered; WriteMessage blocks until the server reads it.
		writeDone := make(chan error, 1)
		go func() {
			writeDone <- c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
		}()

		select {
		case err := <-writeDone:
			t.Fatalf("server read second message while synchronous Bind was active (err = %v)", err)
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseBind)
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Bind) error = %v", err)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("WriteMessage(Del) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Del) error = %v", err)
		}
	})

	t.Run("CustomHook", func(t *testing.T) {
		t.Parallel()

		entered := make(chan struct{})
		release := make(chan struct{})

		srv := &ldap.Server{
			Synchronous: func(msg ldap.Message) bool {
				_, ok := msg.Op.(*ldap.DelRequest)
				return ok
			},
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.DelRequest:
					close(entered)
					<-release
					if n := sess.InFlight(); n != 0 {
						t.Errorf("InFlight() = %d during custom synchronous request, want 0", n)
					}
					sess.Abandon(msg.ID)
					if err := sess.Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil }); err != nil {
						t.Errorf("Upgrade() during custom synchronous request error = %v", err)
					}
					if err := w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess}); err != nil {
						t.Errorf("WriteResponse(Del) error = %v", err)
					}
				case *ldap.CompareRequest:
					_ = w.WriteResponse(&ldap.CompareResponse{Code: ldap.ResultCompareTrue})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage(Del) error = %v", err)
		}
		<-entered

		writeDone := make(chan error, 1)
		go func() {
			writeDone <- c.WriteMessage(ldap.Message{
				ID: 2,
				Op: &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
			})
		}()

		select {
		case err := <-writeDone:
			t.Fatalf("server read second message while custom synchronous request was active (err = %v)", err)
		case <-time.After(30 * time.Millisecond):
		}

		close(release)
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Del) error = %v", err)
		}
		if err := <-writeDone; err != nil {
			t.Fatalf("WriteMessage(Compare) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Compare) error = %v", err)
		}
	})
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

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after panic error = %v, want io.EOF", err)
	}
	if !strings.Contains(logBuf.String(), "boom") {
		t.Fatalf("ErrorLog = %q, want panic message containing %q", logBuf.String(), "boom")
	}
}

func TestServer_ServeTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	t.Run("PopulatesTLSStateInSessionContext", func(t *testing.T) {
		t.Parallel()

		sessCtxTLS := make(chan bool, 1)
		handlerTLS := make(chan bool, 1)
		srv := &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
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

		ln := newPipeListener()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.ServeTLS(ln, "", "")
		}()
		t.Cleanup(func() {
			_ = srv.Close()
			<-done
		})

		tlsClient := tls.Client(ln.Dial(), clientTLS)
		if err := tlsClient.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("client HandshakeContext() error = %v", err)
		}
		c := ldap.NewConn(tlsClient)
		defer c.Close()

		if !<-sessCtxTLS {
			t.Fatal("TLSConnectionState was false in SessionContext")
		}
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		if !<-handlerTLS {
			t.Fatal("TLSConnectionState was false in handler")
		}
	})

	t.Run("HandshakeTimeout", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		srv := &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			ErrorLog:  slog.New(slog.NewTextHandler(&logBuf, nil)),
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{ReadTimeout: 40 * time.Millisecond}
			},
		}

		ln := newPipeListener()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.ServeTLS(ln, "", "")
		}()
		t.Cleanup(func() {
			_ = srv.Close()
			<-done
		})

		raw := ln.Dial()
		defer raw.Close()

		var buf [1]byte
		if _, err := raw.Read(buf[:]); err != io.EOF {
			t.Fatalf("Read after handshake timeout = %v, want io.EOF", err)
		}
	})

	t.Run("ShutdownAbortsPendingHandshake", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		}

		ln := newPipeListener()
		serveErr := make(chan error, 1)
		go func() { serveErr <- srv.ServeTLS(ln, "", "") }()

		raw := ln.Dial()
		defer raw.Close()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown() with stalled TLS handshake error = %v", err)
		}
		if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
			t.Fatalf("ServeTLS() error = %v, want ErrServerClosed", err)
		}
	})

	t.Run("WrappedTLSConn", func(t *testing.T) {
		t.Parallel()

		type wrappedTLSConn struct {
			*tls.Conn
		}

		tlsActive := make(chan bool, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				_, ok := ldap.SessionFromContext(ctx).TLSConnectionState()
				tlsActive <- ok
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}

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
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(wln)
		}()
		t.Cleanup(func() {
			_ = srv.Close()
			<-done
		})

		tlsClient := tls.Client(base.Dial(), clientTLS)
		if err := tlsClient.HandshakeContext(t.Context()); err != nil {
			t.Fatalf("client HandshakeContext() error = %v", err)
		}
		c := ldap.NewConn(tlsClient)
		defer c.Close()

		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		if !<-tlsActive {
			t.Fatal("TLSConnectionState was false for wrapped TLS conn")
		}
	})

	t.Run("PreHandshakenConnWithoutHandshakeContext", func(t *testing.T) {
		t.Parallel()

		tlsActive := make(chan bool, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				_, ok := ldap.SessionFromContext(ctx).TLSConnectionState()
				tlsActive <- ok
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}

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
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(wln)
		}()
		t.Cleanup(func() {
			_ = srv.Close()
			<-done
		})

		c := dialServer(t, base)
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		if !<-tlsActive {
			t.Fatal("TLSConnectionState was false for pre-handshaken conn")
		}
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

type flakyListener struct {
	net.Listener
	remaining atomic.Int32
}

type tempAcceptError struct{}

func (tempAcceptError) Error() string   { return "temporary accept error" }
func (tempAcceptError) Temporary() bool { return true }

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.remaining.Add(-1) >= 0 {
		return nil, fmt.Errorf("accept: %w", tempAcceptError{})
	}
	return l.Listener.Accept()
}

func TestServer_AcceptBackoffOnTemporaryError(t *testing.T) {
	t.Parallel()

	var logBuf bytes.Buffer
	srv := &ldap.Server{
		ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
		}),
	}

	base := newPipeListener()
	flaky := &flakyListener{Listener: base}
	flaky.remaining.Store(2)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(flaky)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})

	c := dialServer(t, base)
	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
}

func TestServer_Shutdown(t *testing.T) {
	t.Parallel()

	t.Run("DrainsInFlightAndSendsNotice", func(t *testing.T) {
		t.Parallel()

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
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		<-reqStarted

		shutdownErr := make(chan error, 1)
		go func() { shutdownErr <- srv.Shutdown(context.Background()) }()

		<-hookCalled
		if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
			t.Fatalf("Serve() error = %v, want ErrServerClosed", err)
		}
		if !ln.isClosed() {
			t.Fatal("listener was not closed by Shutdown")
		}

		// Shutdown must wait for the in-flight request to finish.
		select {
		case err := <-shutdownErr:
			t.Fatalf("Shutdown returned early while request was in flight: %v", err)
		case <-time.After(30 * time.Millisecond):
		}

		close(releaseReq)

		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(resp) error = %v", err)
		}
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

	t.Run("ContextExpiry", func(t *testing.T) {
		t.Parallel()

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
		go func() { _ = srv.Serve(ln) }()

		c := dialServer(t, ln)
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		<-reqStarted

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		if err := srv.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown(short) error = %v, want DeadlineExceeded", err)
		}

		select {
		case <-reqDone:
			t.Fatal("handler context was canceled before Close")
		case <-time.After(20 * time.Millisecond):
		}

		if err := srv.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		<-reqDone
	})
}

func TestServer_Close(t *testing.T) {
	t.Parallel()

	reqStarted := make(chan struct{})
	reqDone := make(chan struct{})
	var shutdownHookCalled atomic.Bool

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
			close(reqStarted)
			<-ctx.Done()
			close(reqDone)
		}),
	}
	srv.RegisterOnShutdown(func() { shutdownHookCalled.Store(true) })

	ln := newPipeListener()
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()

	c := dialServer(t, ln)
	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	<-reqStarted

	if err := srv.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if err := <-serveErr; !errors.Is(err, ldap.ErrServerClosed) {
		t.Fatalf("Serve() error = %v, want ErrServerClosed", err)
	}
	<-reqDone

	if shutdownHookCalled.Load() {
		t.Fatal("RegisterOnShutdown callback was called by Close")
	}
	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after Close error = %v, want io.EOF", err)
	}
}

func TestServer_RegisterOnShutdownNilPanics(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{}
	assertPanics(t, func() { srv.RegisterOnShutdown(nil) })
}
