package ldap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

// pipeListener is an in-memory net.Listener backed by net.Pipe connections.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr("pipe-listener") }

func (l *pipeListener) Dial() net.Conn {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client
	case <-l.done:
		_ = client.Close()
		_ = server.Close()
		return nil
	}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func startTestServer(t *testing.T, srv *ldap.Server) (*pipeListener, func()) {
	t.Helper()
	ln := newPipeListener()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	cleanup := func() {
		_ = ln.Close()
		<-done
	}
	t.Cleanup(cleanup)
	return ln, cleanup
}

func TestAuthzID(t *testing.T) {
	t.Parallel()

	var anon ldap.AuthzID
	if !anon.IsAnonymous() {
		t.Fatal("zero AuthzID should be anonymous")
	}
	if _, ok := anon.DN(); ok {
		t.Fatal("zero AuthzID should not have DN")
	}
	if _, ok := anon.Username(); ok {
		t.Fatal("zero AuthzID should not have Username")
	}

	dnID := ldap.DNAuthzID("uid=alice,dc=example,dc=com")
	if dnID != "dn:uid=alice,dc=example,dc=com" || dnID.IsAnonymous() {
		t.Fatalf("DNAuthzID = %q", dnID)
	}
	if dn, ok := dnID.DN(); !ok || dn != "uid=alice,dc=example,dc=com" {
		t.Fatalf("DN() = (%q, %v)", dn, ok)
	}
	if _, ok := dnID.Username(); ok {
		t.Fatal("DN AuthzID should not have Username")
	}

	userID := ldap.UserAuthzID("alice")
	if userID != "u:alice" || userID.IsAnonymous() {
		t.Fatalf("UserAuthzID = %q", userID)
	}
	if u, ok := userID.Username(); !ok || u != "alice" {
		t.Fatalf("Username() = (%q, %v)", u, ok)
	}
	if _, ok := userID.DN(); ok {
		t.Fatal("user AuthzID should not have DN")
	}

	emptyDN := ldap.AuthzID("dn:")
	if dn, ok := emptyDN.DN(); !ok || dn != "" {
		t.Fatalf("empty dn: DN() = (%q, %v), want (\"\", true)", dn, ok)
	}

	// Case-insensitive prefixes and custom x- prefixes (RFC 4520 §3.12).
	if dn, ok := ldap.AuthzID("DN:cn=bob").DN(); !ok || dn != "cn=bob" {
		t.Fatalf("uppercase DN: DN() = (%q, %v), want (\"cn=bob\", true)", dn, ok)
	}
	if u, ok := ldap.AuthzID("U:bob").Username(); !ok || u != "bob" {
		t.Fatalf("uppercase U: Username() = (%q, %v), want (\"bob\", true)", u, ok)
	}
	if p, v := ldap.AuthzID("X-Custom1:val:ue").Split(); p != "x-custom1" || v != "val:ue" {
		t.Fatalf("Split() = (%q, %q), want (\"x-custom1\", \"val:ue\")", p, v)
	}
	for _, valid := range []ldap.AuthzID{"", "dn:", "dn:cn=alice", "DN:cn=bob", "u:alice", "X-Custom1:val:ue"} {
		if !valid.IsValid() {
			t.Fatalf("AuthzID(%q).IsValid() = false, want true", valid)
		}
	}
	for _, invalid := range []ldap.AuthzID{"no-colon", ":empty", "1bad:val", "bad space:val", "\u212a:kelvin", "u:\xff"} {
		if invalid.IsValid() {
			t.Fatalf("AuthzID(%q).IsValid() = true, want false", invalid)
		}
	}
	for _, noColon := range []ldap.AuthzID{"", "no-colon"} {
		if p, v := noColon.Split(); p != "" || v != "" {
			t.Fatalf("AuthzID(%q).Split() = (%q, %q), want (\"\", \"\")", noColon, p, v)
		}
	}
}

func TestServer_ConcurrentPipelinedAndControls(t *testing.T) {
	t.Parallel()

	releaseFirst := make(chan struct{})
	firstStarted := make(chan struct{})

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.ID {
			case 1:
				close(firstStarted)
				<-releaseFirst
				_ = w.SendResponse(&ldap.CompareResponse{Result: ldap.Result{Code: ldap.ResultCompareTrue}})
			case 2:
				<-firstStarted
				_ = w.SendResponse(
					&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}},
					ldap.Control{Type: "1.2.3.4", Value: []byte("ok")},
				)
				close(releaseFirst)
			}
		}),
	}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
	}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	if err := c.WriteMessage(ldap.Message{
		ID: 2,
		Op: ldap.DelRequest("cn=b"),
	}); err != nil {
		t.Fatalf("WriteMessage(2) error = %v", err)
	}

	// Response 2 must arrive before response 1 (proving concurrent dispatch).
	respA, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(first) error = %v", err)
	}
	wantA := ldap.Message{
		ID:       2,
		Op:       &ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}},
		Controls: []ldap.Control{{Type: "1.2.3.4", Value: []byte("ok")}},
	}
	if !reflect.DeepEqual(respA, wantA) {
		t.Fatalf("first response:\ngot:  %#v\nwant: %#v", respA, wantA)
	}

	respB, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(second) error = %v", err)
	}
	wantB := ldap.Message{
		ID: 1,
		Op: &ldap.CompareResponse{Result: ldap.Result{Code: ldap.ResultCompareTrue}},
	}
	if !reflect.DeepEqual(respB, wantB) {
		t.Fatalf("second response:\ngot:  %#v\nwant: %#v", respB, wantB)
	}
}

func TestServer_DefaultHandler(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	cases := []struct {
		op   ldap.Operation
		want ldap.Operation
	}{
		{
			op:   &ldap.BindRequest{Version: 3, Authentication: ldap.SimpleAuth(nil)},
			want: &ldap.BindResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op: &ldap.SearchRequest{
				Filter: filter.Present("objectClass"),
			},
			want: &ldap.SearchResultDone{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   &ldap.ModifyRequest{Object: "cn=a"},
			want: &ldap.ModifyResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   &ldap.AddRequest{Entry: "cn=a", Attributes: []ldap.Attribute{{Type: "cn", Values: [][]byte{[]byte("a")}}}},
			want: &ldap.AddResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   ldap.DelRequest("cn=a"),
			want: &ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   &ldap.ModifyDNRequest{Entry: "cn=a", NewRDN: "cn=b"},
			want: &ldap.ModifyDNResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
			want: &ldap.CompareResponse{Result: ldap.Result{Code: ldap.ResultUnwillingToPerform}},
		},
		{
			op:   &ldap.ExtendedRequest{Name: "1.2.3.4"},
			want: &ldap.ExtendedResponse{Result: ldap.Result{Code: ldap.ResultProtocolError}},
		},
	}

	for i, tc := range cases {
		id := ldap.MessageID(i + 1)
		if err := c.WriteMessage(ldap.Message{ID: id, Op: tc.op}); err != nil {
			t.Fatalf("case %d: WriteMessage() error = %v", i, err)
		}
		got, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("case %d: ReadMessage() error = %v", i, err)
		}
		want := ldap.Message{ID: id, Op: tc.want}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d:\ngot:  %#v\nwant: %#v", i, got, want)
		}
	}
}

func TestServer_ContextAndSessionState(t *testing.T) {
	t.Parallel()

	type key string
	const baseKey key = "base"
	const connKey key = "conn"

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
			return context.WithValue(ctx, connKey, "from-conn")
		},
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			if ctx.Value(baseKey) != "from-base" || ctx.Value(connKey) != "from-conn" {
				t.Error("context values from BaseContext/SessionContext missing")
			}
			if ldap.ServerFromContext(ctx) != srv {
				t.Error("ServerFromContext mismatch in handler")
			}
			switch msg.Op.(type) {
			case *ldap.BindRequest:
				if !sess.AuthzID().IsAnonymous() {
					t.Errorf("initial AuthzID = %q, want anonymous", sess.AuthzID())
				}
				sess.SetAuthzID(ldap.DNAuthzID("cn=alice"))
				_ = w.SendResponse(&ldap.BindResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			case ldap.DelRequest:
				_ = w.SendResponse(&ldap.DelResponse{
					Result: ldap.Result{
						Code:              ldap.ResultSuccess,
						DiagnosticMessage: string(sess.AuthzID()),
					},
				})
			}
		}),
	}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: ldap.SimpleAuth("pw")},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind) error = %v", err)
	}

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: ldap.DelRequest("cn=x")}); err != nil {
		t.Fatalf("WriteMessage(Del) error = %v", err)
	}
	got, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(Del) error = %v", err)
	}
	delResp, ok := got.Op.(*ldap.DelResponse)
	if !ok || delResp.DiagnosticMessage != "dn:cn=alice" {
		t.Fatalf("DelResponse = %#v, want DiagnosticMessage dn:cn=alice", got.Op)
	}
}

func TestServer_SynchronousRequestsPauseReadLoop(t *testing.T) {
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
				_ = w.SendResponse(&ldap.BindResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			case ldap.DelRequest:
				secondSeen.Store(true)
				_ = w.SendResponse(&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			}
		}),
	}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: ldap.SimpleAuth(nil)},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind) error = %v", err)
	}
	<-bindEntered

	// Pipeline a second request while Bind is still running.
	// net.Pipe is unbuffered, so write in a goroutine; the server must not read it yet.
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- c.WriteMessage(ldap.Message{ID: 2, Op: ldap.DelRequest("cn=x")})
	}()

	select {
	case err := <-writeDone:
		t.Fatalf("server read second message while synchronous Bind was still active (err = %v)", err)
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
}

func TestServer_AbandonAndWait(t *testing.T) {
	t.Parallel()

	t.Run("AbandonDropsWriteAndReservesID", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		abandoned := make(chan struct{})
		release := make(chan struct{})
		writeErrCh := make(chan error, 1)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch op := msg.Op.(type) {
				case *ldap.SearchRequest:
					close(started)
					<-ctx.Done()
					close(abandoned)
					writeErrCh <- w.SendResponse(&ldap.SearchResultDone{Result: ldap.Result{Code: ldap.ResultSuccess}})
					<-release
				case ldap.AbandonRequest:
					sess.Abandon(ldap.MessageID(op))
				}
			}),
		}
		ln, _ := startTestServer(t, srv)

		c := ldap.NewConn(ln.Dial())
		defer func() { _ = c.Close() }()

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: filter.Present("cn")},
		}); err != nil {
			t.Fatalf("WriteMessage(Search) error = %v", err)
		}
		<-started

		if err := c.WriteMessage(ldap.Message{ID: 2, Op: ldap.AbandonRequest(1)}); err != nil {
			t.Fatalf("WriteMessage(Abandon) error = %v", err)
		}
		<-abandoned

		if err := <-writeErrCh; !errors.Is(err, ldap.ErrRequestAbandoned) {
			t.Fatalf("SendResponse after abandon error = %v, want ErrRequestAbandoned", err)
		}

		// Reusing message ID 1 while the abandoned handler has not returned must fail.
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: ldap.DelRequest("cn=dup")}); err != nil {
			t.Fatalf("WriteMessage(dup) error = %v", err)
		}
		close(release)

		notice, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Notice) error = %v", err)
		}
		assertNoticeOfDisconnection(t, notice, ldap.ResultProtocolError)
	})

	t.Run("AbandonAllAndWaitInSynchronous", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		waitErrCh := make(chan error, 1)
		inFlightCh := make(chan int, 2)

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					<-ctx.Done()
				case *ldap.BindRequest:
					inFlightCh <- sess.InFlight()

					// Wait with a short timeout must time out while search is still running.
					shortCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
					defer cancel()
					if err := sess.Wait(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("Wait(shortCtx) = %v, want DeadlineExceeded", err)
					}

					sess.AbandonAll()
					waitErrCh <- sess.Wait(ctx)
					inFlightCh <- sess.InFlight()
					_ = w.SendResponse(&ldap.BindResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
				}
			}),
		}
		ln, _ := startTestServer(t, srv)

		c := ldap.NewConn(ln.Dial())
		defer func() { _ = c.Close() }()

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: filter.Present("cn")},
		}); err != nil {
			t.Fatalf("WriteMessage(Search) error = %v", err)
		}
		<-searchStarted

		if err := c.WriteMessage(ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: ldap.SimpleAuth(nil)},
		}); err != nil {
			t.Fatalf("WriteMessage(Bind) error = %v", err)
		}

		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Bind) error = %v", err)
		}
		if resp.ID != 2 {
			t.Fatalf("Bind response ID = %d, want 2", resp.ID)
		}
		if err := <-waitErrCh; err != nil {
			t.Fatalf("Wait() error = %v", err)
		}
		if before, after := <-inFlightCh, <-inFlightCh; before != 1 || after != 0 {
			t.Fatalf("InFlight before/after = (%d, %d), want (1, 0)", before, after)
		}
	})
}

func TestServer_UpgradeTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	nonSyncErrCh := make(chan error, 1)
	tlsActiveAfterCh := make(chan bool, 1)

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			switch op := msg.Op.(type) {
			case ldap.DelRequest:
				nonSyncErrCh <- sess.Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil })
				_, active := sess.TLSConnectionState()
				tlsActiveAfterCh <- active
				_ = w.SendResponse(&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			case *ldap.ExtendedRequest:
				if op.Name == ldap.OIDStartTLS {
					if _, active := sess.TLSConnectionState(); active {
						t.Error("TLS should not be active before StartTLS")
					}
					if err := w.SendResponse(&ldap.ExtendedResponse{
						Result: ldap.Result{Code: ldap.ResultSuccess},
					}); err != nil {
						t.Errorf("SendResponse(StartTLS) error = %v", err)
						return
					}
					if err := sess.Upgrade(func(nc net.Conn) (net.Conn, error) {
						tc := tls.Server(nc, serverTLS)
						return tc, tc.HandshakeContext(ctx)
					}); err != nil {
						t.Errorf("Session.Upgrade() error = %v", err)
					}
				}
			}
		}),
	}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	// 1. Upgrade outside a synchronous request fails with ErrNotSynchronous.
	if err := c.WriteMessage(ldap.Message{ID: 1, Op: ldap.DelRequest("cn=before")}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(1) error = %v", err)
	}
	if err := <-nonSyncErrCh; !errors.Is(err, ldap.ErrNotSynchronous) {
		t.Fatalf("non-synchronous Upgrade error = %v, want ErrNotSynchronous", err)
	}
	if <-tlsActiveAfterCh {
		t.Fatal("TLS should be false before StartTLS")
	}

	// 2. StartTLS upgrades the session to TLS.
	if err := c.WriteMessage(ldap.Message{
		ID: 2,
		Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
	}); err != nil {
		t.Fatalf("WriteMessage(StartTLS) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(StartTLS) error = %v", err)
	}
	if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
		tc := tls.Client(nc, clientTLS)
		return tc, tc.Handshake()
	}); err != nil {
		t.Fatalf("client Upgrade() error = %v", err)
	}

	// 3. Subsequent request runs over TLS with TLSConnectionState populated.
	if err := c.WriteMessage(ldap.Message{ID: 3, Op: ldap.DelRequest("cn=after")}); err != nil {
		t.Fatalf("WriteMessage(3) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(3) error = %v", err)
	}
	if err := <-nonSyncErrCh; !errors.Is(err, ldap.ErrNotSynchronous) {
		t.Fatalf("post-TLS non-synchronous Upgrade error = %v, want ErrNotSynchronous", err)
	}
	if !<-tlsActiveAfterCh {
		t.Fatal("TLSConnectionState should be active after StartTLS")
	}
}

func TestServer_ImplicitTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientTLS := &tls.Config{InsecureSkipVerify: true}

	sessCtxTLS := make(chan bool, 1)
	srv := &ldap.Server{
		SessionContext: func(ctx context.Context, s *ldap.Session) context.Context {
			_, ok := s.TLSConnectionState()
			sessCtxTLS <- ok
			return ctx
		},
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			_ = w.SendResponse(&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
		}),
	}

	ln := newPipeListener()
	tlsLn := tls.NewListener(ln, serverTLS)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(tlsLn)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	rawClient := ln.Dial()
	tlsClient := tls.Client(rawClient, clientTLS)
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("client Handshake() error = %v", err)
	}
	c := ldap.NewConn(tlsClient)
	defer func() { _ = c.Close() }()

	if !<-sessCtxTLS {
		t.Fatal("TLSConnectionState was not populated in SessionContext for implicit TLS")
	}

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: ldap.DelRequest("cn=x")}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
}

func TestServer_NotifyAndDisconnect(t *testing.T) {
	t.Parallel()

	sendAfterErr := make(chan error, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			switch msg.ID {
			case 1:
				_ = sess.Notify(&ldap.ExtendedResponse{
					Result: ldap.Result{Code: ldap.ResultSuccess},
					Name:   "1.2.3.4",
				})
				_ = w.SendResponse(&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			case 2:
				if err := sess.Disconnect(ldap.ResultUnavailable, "maintenance"); err != nil {
					t.Errorf("Disconnect() error = %v", err)
				}
				// Second Disconnect is a no-op; subsequent SendResponse fails with ErrSessionClosed.
				if err := sess.Disconnect(ldap.ResultUnavailable, "again"); err != nil {
					t.Errorf("second Disconnect() error = %v", err)
				}
				sendAfterErr <- w.SendResponse(&ldap.DelResponse{Result: ldap.Result{Code: ldap.ResultSuccess}})
			}
		}),
	}
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: ldap.DelRequest("cn=x")}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	notif, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(notif) error = %v", err)
	}
	if notif.ID != 0 {
		t.Fatalf("Notify ID = %d, want 0", notif.ID)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(resp 1) error = %v", err)
	}

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: ldap.DelRequest("cn=y")}); err != nil {
		t.Fatalf("WriteMessage(2) error = %v", err)
	}
	notice, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(notice) error = %v", err)
	}
	assertNoticeOfDisconnection(t, notice, ldap.ResultUnavailable)

	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after Disconnect error = %v, want io.EOF", err)
	}
	if err := <-sendAfterErr; !errors.Is(err, ldap.ErrSessionClosed) {
		t.Fatalf("SendResponse after Disconnect error = %v, want ErrSessionClosed", err)
	}
}

func TestServer_ProtocolErrors(t *testing.T) {
	t.Parallel()

	t.Run("MalformedBER", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{}
		ln, _ := startTestServer(t, srv)

		raw := ln.Dial()
		defer func() { _ = raw.Close() }()

		go func() {
			_, _ = raw.Write(mustHex(t, "04 03 66 6f 6f"))
		}()

		c := ldap.NewConn(raw)
		notice, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Notice) error = %v", err)
		}
		assertNoticeOfDisconnection(t, notice, ldap.ResultProtocolError)

		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after notice error = %v, want io.EOF", err)
		}
	})

	t.Run("ZeroMessageID", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{}
		ln, _ := startTestServer(t, srv)

		c := ldap.NewConn(ln.Dial())
		defer func() { _ = c.Close() }()

		if err := c.WriteMessage(ldap.Message{ID: 0, Op: ldap.DelRequest("cn=x")}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		notice, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Notice) error = %v", err)
		}
		assertNoticeOfDisconnection(t, notice, ldap.ResultProtocolError)

		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after notice error = %v, want io.EOF", err)
		}
	})

	t.Run("DuplicateInFlightMessageID", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
				close(started)
				<-ctx.Done()
			}),
		}
		ln, _ := startTestServer(t, srv)

		c := ldap.NewConn(ln.Dial())
		defer func() { _ = c.Close() }()

		if err := c.WriteMessage(ldap.Message{ID: 7, Op: ldap.DelRequest("cn=a")}); err != nil {
			t.Fatalf("WriteMessage(first) error = %v", err)
		}
		<-started

		if err := c.WriteMessage(ldap.Message{ID: 7, Op: ldap.DelRequest("cn=b")}); err != nil {
			t.Fatalf("WriteMessage(dup) error = %v", err)
		}
		notice, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Notice) error = %v", err)
		}
		assertNoticeOfDisconnection(t, notice, ldap.ResultProtocolError)

		if _, err := c.ReadMessage(); err != io.EOF {
			t.Fatalf("ReadMessage after notice error = %v, want io.EOF", err)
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
	ln, _ := startTestServer(t, srv)

	c := ldap.NewConn(ln.Dial())
	defer func() { _ = c.Close() }()

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: ldap.DelRequest("cn=x")}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}
	if _, err := c.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage after panic error = %v, want io.EOF", err)
	}
	if !strings.Contains(logBuf.String(), "boom") {
		t.Fatalf("ErrorLog = %q, want panic message containing %q", logBuf.String(), "boom")
	}
}

func assertNoticeOfDisconnection(t *testing.T, msg ldap.Message, wantCode ldap.ResultCode) {
	t.Helper()
	if msg.ID != 0 {
		t.Fatalf("Notice of Disconnection ID = %d, want 0", msg.ID)
	}
	ext, ok := msg.Op.(*ldap.ExtendedResponse)
	if !ok {
		t.Fatalf("Notice of Disconnection Op = %T, want *ldap.ExtendedResponse", msg.Op)
	}
	if ext.Name != ldap.OIDNoticeOfDisconnection {
		t.Fatalf("Notice of Disconnection Name = %q, want %q", ext.Name, ldap.OIDNoticeOfDisconnection)
	}
	if ext.Code != wantCode {
		t.Fatalf("Notice of Disconnection Code = %v, want %v", ext.Code, wantCode)
	}
}
