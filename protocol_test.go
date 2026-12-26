package ldap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestProtocolDefaults_NonRequestDisconnects(t *testing.T) {
	t.Parallel()

	cases := map[string]func(t *testing.T, raw net.Conn){
		"ResponseOp": func(_ *testing.T, raw net.Conn) {
			_ = ldap.NewConn(raw).WriteMessage(ldap.Message{
				ID: 1,
				Op: &ldap.BindResponse{Code: ldap.ResultSuccess},
			})
		},
		"UnknownOp": func(t *testing.T, raw net.Conn) {
			// LDAPMessage { messageID 1, [APPLICATION 29] "" } decodes with Op == nil.
			_, _ = raw.Write(mustHex(t, "30 05 02 01 01 5d 00"))
		},
	}

	for name, send := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var called atomic.Bool
			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(context.Context, ldap.ResponseWriter, ldap.Message) {
					called.Store(true)
				}),
			}
			ln := startServer(t, srv)
			raw := ln.Dial()
			defer raw.Close()

			go send(t, raw)
			assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultProtocolError)
			if called.Load() {
				t.Fatal("handler was called for non-request operation")
			}
		})
	}
}

func TestProtocolDefaults_Abandon(t *testing.T) {
	t.Parallel()

	started := make(chan struct{})
	abandonedCause := make(chan error, 1)
	abandonSeen := make(chan ldap.MessageID, 1)

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
			switch op := msg.Op.(type) {
			case *ldap.SearchRequest:
				close(started)
				<-ctx.Done()
				abandonedCause <- context.Cause(ctx)
			case *ldap.AbandonRequest:
				abandonSeen <- op.MessageID
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(Search) error = %v", err)
	}
	<-started

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}}); err != nil {
		t.Fatalf("WriteMessage(Abandon) error = %v", err)
	}
	if cause := <-abandonedCause; !errors.Is(cause, ldap.ErrRequestAbandoned) {
		t.Fatalf("context.Cause(ctx) = %v, want ErrRequestAbandoned", cause)
	}
	if got := <-abandonSeen; got != 1 {
		t.Fatalf("handler saw AbandonRequest.MessageID = %d, want 1", got)
	}
}

func TestProtocolDefaults_Unbind(t *testing.T) {
	t.Parallel()

	unbindCtxErr := make(chan error, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
			if _, ok := msg.Op.(*ldap.UnbindRequest); ok {
				unbindCtxErr <- ctx.Err()
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}}); err != nil {
		t.Fatalf("WriteMessage(Unbind) error = %v", err)
	}
	if err := <-unbindCtxErr; err != nil {
		t.Fatalf("ctx.Err() inside Unbind handler = %v, want nil", err)
	}
	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after Unbind error = %v, want io.EOF", err)
	}
}

func TestProtocolDefaults_Bind(t *testing.T) {
	t.Parallel()

	searchStarted := make(chan struct{}, 2)
	searchDone := make(chan error, 2)
	var bindHandlerCalls atomic.Int32
	authzSeen := make(chan ldap.AuthzID, 4)
	inFlightAtBind := make(chan int, 2)

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			switch op := msg.Op.(type) {
			case *ldap.BindRequest:
				bindHandlerCalls.Add(1)
				inFlightAtBind <- sess.InFlight()
				authzSeen <- sess.AuthzID()
				sess.SetAuthzID(ldap.DNAuthzID(op.Name))
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			case *ldap.SearchRequest:
				searchStarted <- struct{}{}
				<-ctx.Done()
				searchDone <- context.Cause(ctx)
			case *ldap.DelRequest:
				authzSeen <- sess.AuthzID()
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	// 1. Authenticate as cn=alice.
	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Name: "cn=alice", Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind 1) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind 1) error = %v", err)
	}
	<-inFlightAtBind
	<-authzSeen

	// 2. Start an in-flight search, then send a v2 Bind:
	// must abandon+wait for the search, reset authzID, and respond protocolError without calling handler.
	if err := c.WriteMessage(ldap.Message{
		ID: 2,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(Search 2) error = %v", err)
	}
	<-searchStarted

	if err := c.WriteMessage(ldap.Message{
		ID: 3,
		Op: &ldap.BindRequest{Version: 2, Name: "cn=bob", Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind v2) error = %v", err)
	}
	resp, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(Bind v2) error = %v", err)
	}
	br, ok := resp.Op.(*ldap.BindResponse)
	if !ok || br.Code != ldap.ResultProtocolError {
		t.Fatalf("Bind v2 response = %#v, want ResultProtocolError", resp.Op)
	}
	if cause := <-searchDone; !errors.Is(cause, ldap.ErrRequestAbandoned) {
		t.Fatalf("in-flight search cause = %v, want ErrRequestAbandoned", cause)
	}
	if n := bindHandlerCalls.Load(); n != 1 {
		t.Fatalf("bind handler calls = %d, want 1 (v2 must not reach handler)", n)
	}

	// Verify session identity was reset to anonymous by the failed v2 Bind.
	if err := c.WriteMessage(ldap.Message{ID: 4, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage(Del) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Del) error = %v", err)
	}
	if got := <-authzSeen; !got.IsAnonymous() {
		t.Fatalf("AuthzID after v2 Bind = %q, want anonymous", got)
	}

	// 3. Re-bind as cn=bob, start another search, then send a v3 Bind:
	// handler must observe InFlight == 0 and anonymous AuthzID.
	if err := c.WriteMessage(ldap.Message{
		ID: 5,
		Op: &ldap.BindRequest{Version: 3, Name: "cn=bob", Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind 5) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind 5) error = %v", err)
	}
	<-inFlightAtBind
	<-authzSeen

	if err := c.WriteMessage(ldap.Message{
		ID: 6,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(Search 6) error = %v", err)
	}
	<-searchStarted

	if err := c.WriteMessage(ldap.Message{
		ID: 7,
		Op: &ldap.BindRequest{Version: 3, Name: "cn=carol", Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind 7) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind 7) error = %v", err)
	}
	if cause := <-searchDone; !errors.Is(cause, ldap.ErrRequestAbandoned) {
		t.Fatalf("second search cause = %v, want ErrRequestAbandoned", cause)
	}
	if n := <-inFlightAtBind; n != 0 {
		t.Fatalf("InFlight inside Bind handler = %d, want 0", n)
	}
	if got := <-authzSeen; !got.IsAnonymous() {
		t.Fatalf("AuthzID inside Bind handler = %q, want anonymous", got)
	}
}

func TestProtocolDefaults_StartTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	for name, tlsCfg := range map[string]*tls.Config{
		"NotConfigured":     nil,
		"WithoutCertSource": {MinVersion: tls.VersionTLS13},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var handlerCalled atomic.Bool
			srv := &ldap.Server{
				TLSConfig: tlsCfg,
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					if _, ok := msg.Op.(*ldap.ExtendedRequest); ok {
						handlerCalled.Store(true)
					}
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			if err := c.WriteMessage(ldap.Message{
				ID: 1,
				Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			}); err != nil {
				t.Fatalf("WriteMessage(StartTLS) error = %v", err)
			}
			resp, err := c.ReadMessage()
			if err != nil {
				t.Fatalf("ReadMessage(StartTLS) error = %v", err)
			}
			er, ok := resp.Op.(*ldap.ExtendedResponse)
			if !ok || er.Code != ldap.ResultProtocolError || er.Name != "" {
				t.Fatalf("StartTLS response = %#v, want ResultProtocolError with empty Name", resp.Op)
			}
			if handlerCalled.Load() {
				t.Fatal("StartTLS reached inner handler")
			}

			// Session remains open after rejected StartTLS.
			if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
				t.Fatalf("WriteMessage(Del) error = %v", err)
			}
			if _, err := c.ReadMessage(); err != nil {
				t.Fatalf("ReadMessage(Del) error = %v", err)
			}
		})
	}

	t.Run("RejectsRequestValue", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{TLSConfig: serverTLS.Clone()}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS, Value: []byte{}},
		}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}
		er, ok := resp.Op.(*ldap.ExtendedResponse)
		if !ok || er.Code != ldap.ResultProtocolError || er.Name != ldap.OIDStartTLS {
			t.Fatalf("StartTLS response = %#v, want ResultProtocolError with OIDStartTLS", resp.Op)
		}
	})

	t.Run("RejectsWithInFlightOperations", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		release := make(chan struct{})
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				close(started)
				<-release
				_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))
		defer close(release)

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
		}); err != nil {
			t.Fatalf("WriteMessage(Search) error = %v", err)
		}
		<-started

		if err := c.WriteMessage(ldap.Message{
			ID: 2,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}
		er, ok := resp.Op.(*ldap.ExtendedResponse)
		if !ok || er.Code != ldap.ResultOperationsError || er.Name != ldap.OIDStartTLS {
			t.Fatalf("StartTLS response = %#v, want ResultOperationsError with OIDStartTLS", resp.Op)
		}
	})

	t.Run("SuccessAndAlreadyActive", func(t *testing.T) {
		t.Parallel()

		tlsActive := make(chan bool, 1)
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				_, active := ldap.SessionFromContext(ctx).TLSConnectionState()
				tlsActive <- active
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}
		er, ok := resp.Op.(*ldap.ExtendedResponse)
		if !ok || er.Code != ldap.ResultSuccess || er.Name != ldap.OIDStartTLS {
			t.Fatalf("StartTLS response = %#v, want ResultSuccess with OIDStartTLS", resp.Op)
		}

		if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
			tc := tls.Client(nc, clientTLS)
			return tc, tc.HandshakeContext(t.Context())
		}); err != nil {
			t.Fatalf("client Upgrade() error = %v", err)
		}

		// Subsequent request runs over TLS.
		if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
			t.Fatalf("WriteMessage(Del) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Del) error = %v", err)
		}
		if !<-tlsActive {
			t.Fatal("TLSConnectionState was false after StartTLS")
		}

		// Second StartTLS on active TLS is rejected with operationsError.
		if err := c.WriteMessage(ldap.Message{
			ID: 3,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}); err != nil {
			t.Fatalf("WriteMessage(second StartTLS) error = %v", err)
		}
		resp2, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(second StartTLS) error = %v", err)
		}
		er2, ok := resp2.Op.(*ldap.ExtendedResponse)
		if !ok || er2.Code != ldap.ResultOperationsError || er2.Name != ldap.OIDStartTLS {
			t.Fatalf("second StartTLS response = %#v, want ResultOperationsError with OIDStartTLS", resp2.Op)
		}
	})

	t.Run("HandshakeFailureClosesSession", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			ErrorLog:  slog.New(slog.NewTextHandler(&logBuf, nil)),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}

		// Send non-TLS bytes to fail the server's handshake.
		_, _ = c.NetConn().Write([]byte("not a TLS ClientHello\r\n"))
		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after failed StartTLS handshake = %v, want io.EOF", err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if !strings.Contains(logBuf.String(), "StartTLS handshake failed") {
			t.Fatalf("ErrorLog = %q, want StartTLS handshake failure", logBuf.String())
		}
	})

	t.Run("HandshakeTimeoutClosesSession", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			ErrorLog:  slog.New(slog.NewTextHandler(&logBuf, nil)),
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{ReadTimeout: 40 * time.Millisecond}
			},
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}

		// Stall without starting the TLS handshake; server must time out and close.
		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after StartTLS handshake timeout = %v, want io.EOF", err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if !strings.Contains(logBuf.String(), "StartTLS handshake failed") {
			t.Fatalf("ErrorLog = %q, want StartTLS handshake failure", logBuf.String())
		}
	})
}

func TestProtocolDefaults_DisableAndReorder(t *testing.T) {
	t.Parallel()

	seenOuter := make(chan ldap.MessageID, 4)
	seenInner := make(chan ldap.MessageID, 4)

	outer := func(next ldap.Handler) ldap.Handler {
		return ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			seenOuter <- msg.ID
			next.ServeLDAP(ctx, w, msg)
		})
	}
	inner := ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
		seenInner <- msg.ID
		if _, ok := msg.Op.(*ldap.DelRequest); ok {
			_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
		}
	})

	srv := &ldap.Server{
		DisableProtocolDefaults: true,
		Handler:                 outer(ldap.ProtocolDefaults(inner)),
	}
	c := dialServer(t, startServer(t, srv))

	// Bad-version Bind is observed by outer, intercepted by ProtocolDefaults, never reaches inner.
	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 2, Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind v2) error = %v", err)
	}
	resp, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(Bind v2) error = %v", err)
	}
	if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultProtocolError {
		t.Fatalf("Bind v2 response = %#v, want ResultProtocolError", resp.Op)
	}

	// Normal request passes through outer -> ProtocolDefaults -> inner.
	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage(Del) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Del) error = %v", err)
	}

	if id1, id2 := <-seenOuter, <-seenOuter; id1 != 1 || id2 != 2 {
		t.Fatalf("outer saw IDs (%d, %d), want (1, 2)", id1, id2)
	}
	if id := <-seenInner; id != 2 {
		t.Fatalf("inner saw ID %d, want 2", id)
	}
}

func TestProtocolDefaults_NilNext(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		DisableProtocolDefaults: true,
		Handler:                 ldap.ProtocolDefaults(nil),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage(Del) error = %v", err)
	}
	resp, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(Del) error = %v", err)
	}
	if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultUnwillingToPerform {
		t.Fatalf("response = %#v, want ResultUnwillingToPerform", resp.Op)
	}
}
