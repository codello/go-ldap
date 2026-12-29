package ldap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func dialClientSession(t *testing.T, ln *pipeListener) *ldap.ClientSession {
	t.Helper()
	nc := ln.Dial()
	if nc == nil {
		t.Fatal("pipeListener.Dial() returned nil (listener closed)")
	}
	sess, err := ldap.NewClientSession(t.Context(), nc, nil)
	if err != nil {
		t.Fatalf("NewClientSession() error = %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func TestNewClientSession_NilPanics(t *testing.T) {
	t.Parallel()
	assertPanics(t, func() {
		_, _ = ldap.NewClientSession(t.Context(), nil, nil)
	})
}

func TestClientSession_MetadataAndContext(t *testing.T) {
	t.Parallel()

	t.Run("plain connection", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		drainDone := make(chan struct{})
		go func() {
			defer close(drainDone)
			_, _ = io.Copy(io.Discard, serverConn)
		}()
		defer func() {
			_ = serverConn.Close()
			<-drainDone
		}()

		sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		if sess.LocalAddr() == nil || sess.RemoteAddr() == nil {
			t.Fatalf("LocalAddr=%v, RemoteAddr=%v; want non-nil", sess.LocalAddr(), sess.RemoteAddr())
		}
		if _, ok := sess.TLSConnectionState(); ok {
			t.Fatal("TLSConnectionState() ok = true, want false")
		}
		if err := sess.Context().Err(); err != nil {
			t.Fatalf("Context().Err() = %v, want nil", err)
		}

		if err := sess.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		// Idempotent second Close.
		if err := sess.Close(); err != nil {
			t.Fatalf("second Close() error = %v, want nil", err)
		}
		select {
		case <-sess.Context().Done():
		default:
			t.Fatal("Context().Done() not closed after Close()")
		}
		if cause := context.Cause(sess.Context()); !errors.Is(cause, ldap.ErrSessionClosed) {
			t.Fatalf("context.Cause() = %v, want ErrSessionClosed", cause)
		}
	})

	t.Run("pre-existing TLS connection", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		srv := &ldap.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
		ln := newPipeListener()
		serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

		nc := ln.Dial()
		tc := tls.Client(nc, &tls.Config{InsecureSkipVerify: true})
		sess, err := ldap.NewClientSession(t.Context(), tc, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		defer sess.Close()

		cs, ok := sess.TLSConnectionState()
		if !ok || !cs.HandshakeComplete {
			t.Fatalf("TLSConnectionState() = (%+v, %v), want handshake complete", cs, ok)
		}
		// StartTLS must fail when TLS is already active.
		if err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true}); err == nil {
			t.Fatal("StartTLS on TLS connection error = nil, want error")
		}
	})

	t.Run("canceled context closes conn and returns error", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		defer serverConn.Close()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		if _, err := ldap.NewClientSession(ctx, clientConn, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("NewClientSession(canceled) error = %v, want context.Canceled", err)
		}
		if _, err := clientConn.Write([]byte("x")); err == nil {
			t.Fatal("clientConn still open after failed NewClientSession")
		}
	})
}

func TestClientSession_Multiplexing(t *testing.T) {
	t.Parallel()

	const n = 8
	var arrived atomic.Int32
	allArrived := make(chan struct{})

	mux := &ldap.ServeMux{}
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		if arrived.Add(1) == n {
			close(allArrived)
		}
		<-allArrived
		return req.Entry == string(req.AVA.Value), nil
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			want := i%2 == 0
			val := "match"
			if !want {
				val = "other"
			}
			got, err := client.Compare(t.Context(), &ldap.CompareRequest{
				Entry: "match",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte(val)},
			})
			if err != nil {
				errs <- err
				return
			}
			if got != want {
				errs <- errors.New("unexpected compare result")
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent Compare error: %v", err)
	}
}

func TestClientSession_Bind(t *testing.T) {
	t.Parallel()

	t.Run("SimpleBind success and error with controls", func(t *testing.T) {
		t.Parallel()
		respCtrl := ldap.Control{Type: "1.2.3.4", Value: []byte("policy")}
		mux := &ldap.ServeMux{}
		mux.HandleBind(func(ctx context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
			if req.Version != 3 {
				return nil, ldap.Errorf(ldap.ResultProtocolError, "got version %d", req.Version)
			}
			ldap.AddResponseControl(ctx, respCtrl)
			simple, ok := req.Authentication.(*ldap.SimpleAuth)
			if !ok {
				return nil, ldap.Errorf(ldap.ResultInvalidCredentials, "bad auth")
			}
			if req.Name == "" && len(simple.Password) == 0 {
				return &ldap.BindResponse{}, nil
			}
			if string(simple.Password) != "secret" {
				return nil, ldap.Errorf(ldap.ResultInvalidCredentials, "bad password")
			}
			return &ldap.BindResponse{}, nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)

		var gotCtrls []ldap.Control
		if err := sess.SimpleBind(t.Context(), "cn=alice", []byte("secret"), ldap.ResponseControls(&gotCtrls)); err != nil {
			t.Fatalf("SimpleBind() error = %v", err)
		}
		if len(gotCtrls) != 1 || gotCtrls[0].Type != respCtrl.Type {
			t.Fatalf("ResponseControls = %+v, want [%+v]", gotCtrls, respCtrl)
		}

		// Anonymous bind (empty DN and empty password) succeeds.
		if err := sess.SimpleBind(t.Context(), "", nil); err != nil {
			t.Fatalf("SimpleBind(anonymous) error = %v", err)
		}

		// Non-empty DN with empty password must fail locally without sending.
		for _, pw := range [][]byte{nil, {}} {
			if err := sess.SimpleBind(t.Context(), "cn=alice", pw); err == nil {
				t.Fatalf("SimpleBind(cn=alice, %#v) error = nil, want error", pw)
			}
		}

		gotCtrls = nil
		err := sess.SimpleBind(t.Context(), "cn=alice", []byte("wrong"), ldap.ResponseControls(&gotCtrls))
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultInvalidCredentials {
			t.Fatalf("SimpleBind(wrong) error = %v, want ResultInvalidCredentials", err)
		}
		if len(gotCtrls) != 1 || gotCtrls[0].Type != respCtrl.Type {
			t.Fatalf("error ResponseControls = %+v, want [%+v]", gotCtrls, respCtrl)
		}
	})

	t.Run("Bind defaults version and allows SASLBindInProgress", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleBind(func(_ context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
			if req.Version != 3 {
				return nil, ldap.Errorf(ldap.ResultProtocolError, "version = %d", req.Version)
			}
			return &ldap.BindResponse{
				Code:            ldap.ResultSASLBindInProgress,
				ServerSASLCreds: []byte("challenge"),
			}, nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)

		resp, err := sess.Bind(t.Context(), &ldap.BindRequest{
			Authentication: &ldap.SASLCredentials{Mechanism: "TEST"},
		})
		if err != nil {
			t.Fatalf("Bind() error = %v", err)
		}
		if resp.Code != ldap.ResultSASLBindInProgress || string(resp.ServerSASLCreds) != "challenge" {
			t.Fatalf("Bind() = %+v, want SASLBindInProgress with challenge", resp)
		}

		// SimpleBind must treat SASLBindInProgress as an error.
		err = sess.SimpleBind(t.Context(), "cn=alice", []byte("pw"))
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultSASLBindInProgress {
			t.Fatalf("SimpleBind() error = %v, want ResultSASLBindInProgress", err)
		}

		if _, err := sess.Bind(t.Context(), nil); err == nil {
			t.Fatal("Bind(nil) error = nil, want error")
		}
	})

	t.Run("Bind serializes against in-flight ops and cancel before write keeps session open", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			opStarted := make(chan struct{})
			releaseOp := make(chan struct{})
			bindStarted := make(chan struct{})
			releaseBind := make(chan struct{})
			var events []string
			var mu sync.Mutex
			record := func(e string) {
				mu.Lock()
				events = append(events, e)
				mu.Unlock()
			}

			mux := &ldap.ServeMux{}
			mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
				if req.Entry == "slow" {
					record("op1-start")
					close(opStarted)
					<-releaseOp
					record("op1-end")
				} else {
					record("op2")
				}
				return true, nil
			})
			mux.HandleBind(func(_ context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				record("bind-start")
				close(bindStarted)
				<-releaseBind
				record("bind-end")
				return &ldap.BindResponse{}, nil
			})

			ln := startServer(t, &ldap.Server{Handler: mux})
			sess := dialClientSession(t, ln)
			client := &ldap.Client{Transport: sess}

			// Start slow in-flight op.
			op1Done := make(chan error, 1)
			go func() {
				_, err := client.Compare(t.Context(), &ldap.CompareRequest{
					Entry: "slow",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
				})
				op1Done <- err
			}()
			<-opStarted

			// Canceled Bind while waiting for op1 must not break the session.
			cancelCtx, cancel := context.WithCancel(t.Context())
			bindCancelErr := make(chan error, 1)
			go func() {
				bindCancelErr <- sess.SimpleBind(cancelCtx, "cn=cancel", []byte("pw"))
			}()
			synctest.Wait()
			cancel()
			if err := <-bindCancelErr; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled Bind error = %v, want context.Canceled", err)
			}

			// Start a real Bind; it must wait for op1 before starting.
			bindDone := make(chan error, 1)
			go func() {
				bindDone <- sess.SimpleBind(t.Context(), "cn=alice", []byte("pw"))
			}()
			synctest.Wait()
			select {
			case <-bindStarted:
				t.Fatal("Bind started before in-flight op completed")
			default:
			}

			// Release op1; Bind should now start.
			close(releaseOp)
			if err := <-op1Done; err != nil {
				t.Fatalf("op1 error = %v", err)
			}
			<-bindStarted

			// Start op2 while Bind is running; op2 must wait until Bind finishes.
			op2Done := make(chan error, 1)
			go func() {
				_, err := client.Compare(t.Context(), &ldap.CompareRequest{
					Entry: "fast",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("b")},
				})
				op2Done <- err
			}()
			synctest.Wait()
			select {
			case err := <-op2Done:
				t.Fatalf("op2 completed while Bind was in progress (err=%v)", err)
			default:
			}

			close(releaseBind)
			if err := <-bindDone; err != nil {
				t.Fatalf("Bind error = %v", err)
			}
			if err := <-op2Done; err != nil {
				t.Fatalf("op2 error = %v", err)
			}

			want := []string{"op1-start", "op1-end", "bind-start", "bind-end", "op2"}
			mu.Lock()
			got := slices.Clone(events)
			mu.Unlock()
			if !slices.Equal(got, want) {
				t.Fatalf("event order = %v, want %v", got, want)
			}
		})
	})

	t.Run("Bind canceled after write closes session", func(t *testing.T) {
		t.Parallel()
		bindReceived := make(chan struct{})
		mux := &ldap.ServeMux{}
		mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
			close(bindReceived)
			<-ctx.Done()
			return nil, ctx.Err()
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)

		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			errCh <- sess.SimpleBind(ctx, "cn=alice", []byte("pw"))
		}()
		<-bindReceived
		cancel()

		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("SimpleBind() error = %v, want context.Canceled", err)
		}
		select {
		case <-sess.Context().Done():
		default:
			t.Fatal("session Context not closed after interrupted Bind")
		}
	})
}

func TestClientSession_StartTLS(t *testing.T) {
	t.Parallel()

	t.Run("upgrades session and rejects duplicate StartTLS", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(ctx context.Context, _ *ldap.CompareRequest) (bool, error) {
			_, ok := ldap.SessionFromContext(ctx).TLSConnectionState()
			return ok, nil
		})

		ln := startServer(t, &ldap.Server{
			Handler:   mux,
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		// Before StartTLS: server sees no TLS.
		got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=test",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("test")},
		})
		if err != nil || got {
			t.Fatalf("before StartTLS Compare = (%v, %v), want (false, nil)", got, err)
		}

		if err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true}); err != nil {
			t.Fatalf("StartTLS() error = %v", err)
		}
		if cs, ok := sess.TLSConnectionState(); !ok || !cs.HandshakeComplete {
			t.Fatalf("TLSConnectionState() = (%+v, %v), want active", cs, ok)
		}

		// After StartTLS: server sees TLS.
		got, err = client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=test",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("test")},
		})
		if err != nil || !got {
			t.Fatalf("after StartTLS Compare = (%v, %v), want (true, nil)", got, err)
		}

		// Duplicate StartTLS must fail cleanly while keeping session usable.
		if err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true}); err == nil {
			t.Fatal("second StartTLS() error = nil, want error")
		}
		got, err = client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=test",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("test")},
		})
		if err != nil || !got {
			t.Fatalf("Compare after duplicate StartTLS = (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("server refusal leaves cleartext session open", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
			return true, nil
		})
		// Server with no TLSConfig rejects StartTLS with ResultProtocolError.
		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true})
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultProtocolError {
			t.Fatalf("StartTLS() error = %v, want ResultProtocolError", err)
		}
		if _, ok := sess.TLSConnectionState(); ok {
			t.Fatal("TLSConnectionState() ok = true after refusal, want false")
		}

		// Session must still work in cleartext.
		got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=test",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("test")},
		})
		if err != nil || !got {
			t.Fatalf("Compare after StartTLS refusal = (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("handshake failure closes session", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		logger, _ := newTestLogger()
		ln := startServer(t, &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			ErrorLog:  logger,
		})
		sess := dialClientSession(t, ln)

		// Default tls.Config rejects self-signed cert.
		err := sess.StartTLS(t.Context(), &tls.Config{ServerName: "example.com"})
		if err == nil {
			t.Fatal("StartTLS() with untrusted cert succeeded, want error")
		}
		select {
		case <-sess.Context().Done():
		default:
			t.Fatal("session Context not closed after handshake failure")
		}
	})

	t.Run("invalid TLSConfig rejected before sending", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
			return true, nil
		})
		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		for _, cfg := range []*tls.Config{nil, {}} {
			if err := sess.StartTLS(t.Context(), cfg); err == nil {
				t.Fatalf("StartTLS(%+v) error = nil, want error", cfg)
			}
		}

		// Session remains open and usable.
		if got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=test",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("test")},
		}); err != nil || !got {
			t.Fatalf("Compare after invalid StartTLS config = (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("StartTLS via RoundTrip rejected", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		defer sess.Close()
		defer serverConn.Close()

		var gotErr error
		for _, err := range sess.RoundTrip(t.Context(), &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}) {
			gotErr = err
		}
		if gotErr == nil {
			t.Fatal("RoundTrip(StartTLS) error = nil, want error")
		}
	})
}

func TestClientSession_AbandonOnCancelAndEarlyBreak(t *testing.T) {
	t.Parallel()

	t.Run("context cancel sends Abandon and keeps session usable", func(t *testing.T) {
		t.Parallel()
		started := make(chan struct{})
		abandoned := make(chan struct{})

		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(ctx context.Context, req *ldap.CompareRequest) (bool, error) {
			if req.Entry == "block" {
				close(started)
				<-ctx.Done()
				if errors.Is(context.Cause(ctx), ldap.ErrRequestAbandoned) {
					close(abandoned)
				}
				return false, ctx.Err()
			}
			return true, nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() {
			_, err := client.Compare(ctx, &ldap.CompareRequest{
				Entry: "block",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
			})
			errCh <- err
		}()
		<-started
		cancel()

		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Compare error = %v, want context.Canceled", err)
		}
		select {
		case <-abandoned:
		case <-time.After(2 * time.Second):
			t.Fatal("server handler was not abandoned")
		}

		// Session remains usable.
		got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "ok",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
		})
		if err != nil || !got {
			t.Fatalf("subsequent Compare = (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("early break abandons streaming search", func(t *testing.T) {
		t.Parallel()
		abandoned := make(chan struct{})
		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=1"}); err != nil {
				return err
			}
			<-ctx.Done()
			if errors.Is(context.Cause(ctx), ldap.ErrRequestAbandoned) {
				close(abandoned)
			}
			return ctx.Err()
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		var got []string
		for entry, err := range client.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		}).Entries() {
			if err != nil {
				t.Fatalf("Entries() error = %v", err)
			}
			got = append(got, entry.ObjectName)
			break
		}
		if !slices.Equal(got, []string{"cn=1"}) {
			t.Fatalf("got entries = %v, want [cn=1]", got)
		}
		select {
		case <-abandoned:
		case <-time.After(2 * time.Second):
			t.Fatal("streaming search was not abandoned on early break")
		}
	})
}

func TestClientSession_CloseSendsUnbind(t *testing.T) {
	t.Parallel()

	unbindSeen := make(chan struct{})
	mux := &ldap.ServeMux{}
	mux.HandleUnbind(func(_ context.Context, _ *ldap.UnbindRequest) {
		close(unbindSeen)
	})
	mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
		return true, nil
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	// Start the session with one operation, then close.
	if _, err := client.Compare(t.Context(), &ldap.CompareRequest{
		Entry: "cn=a",
		AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
	}); err != nil {
		t.Fatalf("Compare() error = %v", err)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	select {
	case <-unbindSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive UnbindRequest")
	}

	_, err := client.Compare(t.Context(), &ldap.CompareRequest{
		Entry: "cn=a",
		AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
	})
	if !errors.Is(err, ldap.ErrSessionClosed) {
		t.Fatalf("Compare after Close error = %v, want ErrSessionClosed", err)
	}
}

func TestClientSession_UnsolicitedNotifications(t *testing.T) {
	t.Parallel()

	t.Run("Notice of Disconnection fails pending op and sets Context cause", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(ctx context.Context, _ *ldap.CompareRequest) (bool, error) {
			_ = ldap.SessionFromContext(ctx).Disconnect(ldap.ResultUnavailable, "server shutting down")
			return false, nil
		})

		logger, _ := newTestLogger()
		ln := startServer(t, &ldap.Server{Handler: mux, ErrorLog: logger})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		_, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=a",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
		})
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultUnavailable || ldapErr.DiagnosticMessage != "server shutting down" {
			t.Fatalf("Compare() error = %v, want ResultUnavailable(server shutting down)", err)
		}

		<-sess.Context().Done()
		cause, ok := errors.AsType[*ldap.Error](context.Cause(sess.Context()))
		if !ok || cause.Code != ldap.ResultUnavailable {
			t.Fatalf("context.Cause() = %v, want ResultUnavailable", context.Cause(sess.Context()))
		}
	})

	t.Run("custom unsolicited notification invokes OnNotification", func(t *testing.T) {
		t.Parallel()
		notifyCh := make(chan *ldap.ExtendedResponse, 1)
		ctrlCh := make(chan []ldap.Control, 1)

		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(ctx context.Context, _ *ldap.CompareRequest) (bool, error) {
			_ = ldap.SessionFromContext(ctx).Notify(
				&ldap.ExtendedResponse{
					Code:  ldap.ResultSuccess,
					Name:  "1.2.3.4.5",
					Value: []byte("hello"),
				},
				ldap.Control{Type: "1.2.3.4.6"},
			)
			return true, nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		nc := ln.Dial()
		sess, err := ldap.NewClientSession(t.Context(), nc, &ldap.ClientSessionConfig{
			OnNotification: func(resp *ldap.ExtendedResponse, controls []ldap.Control) {
				notifyCh <- resp
				ctrlCh <- controls
			},
		})
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		defer sess.Close()

		client := &ldap.Client{Transport: sess}
		got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=a",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
		})
		if err != nil || !got {
			t.Fatalf("Compare() = (%v, %v), want (true, nil)", got, err)
		}

		select {
		case resp := <-notifyCh:
			if resp.Name != "1.2.3.4.5" || string(resp.Value) != "hello" {
				t.Fatalf("notification = %+v, want OID 1.2.3.4.5 value hello", resp)
			}
			ctrls := <-ctrlCh
			if len(ctrls) != 1 || ctrls[0].Type != "1.2.3.4.6" {
				t.Fatalf("notification controls = %+v, want [1.2.3.4.6]", ctrls)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("OnNotification was not called")
		}
	})
}

func TestClientSession_MaxMessageSize(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleSearch(func(_ context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		return w.WriteEntry(&ldap.SearchResultEntry{
			ObjectName: "cn=big",
			Attributes: []ldap.PartialAttribute{
				{Type: "data", Values: [][]byte{bytes.Repeat([]byte("x"), 1024)}},
			},
		})
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	nc := ln.Dial()
	sess, err := ldap.NewClientSession(t.Context(), nc, &ldap.ClientSessionConfig{
		MaxMessageSize: 128,
	})
	if err != nil {
		t.Fatalf("NewClientSession() error = %v", err)
	}
	defer sess.Close()

	client := &ldap.Client{Transport: sess}
	_, err = client.Search(t.Context(), &ldap.SearchRequest{
		Filter: &filter.Present{Attribute: "objectClass"},
	}).Collect()
	if !errors.Is(err, ldap.ErrMessageTooLarge) {
		t.Fatalf("Search() error = %v, want ErrMessageTooLarge", err)
	}
	<-sess.Context().Done()
	if !errors.Is(context.Cause(sess.Context()), ldap.ErrMessageTooLarge) {
		t.Fatalf("context.Cause() = %v, want ErrMessageTooLarge", context.Cause(sess.Context()))
	}
}

func TestClientSession_EncodeErrorKeepsSessionOpen(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
		return true, nil
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	// SearchRequest with nil Filter fails BER encoding.
	_, err := client.Search(t.Context(), &ldap.SearchRequest{}).Collect()
	if _, ok := errors.AsType[*ldap.EncodeError](err); !ok {
		t.Fatalf("Search(nil filter) error = %v, want *EncodeError", err)
	}

	// Session must remain usable after an EncodeError.
	got, err := client.Compare(t.Context(), &ldap.CompareRequest{
		Entry: "cn=a",
		AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
	})
	if err != nil || !got {
		t.Fatalf("Compare after EncodeError = (%v, %v), want (true, nil)", got, err)
	}
}

func TestClientSession_RoundTripSpecialRequests(t *testing.T) {
	t.Parallel()

	t.Run("nil request", func(t *testing.T) {
		t.Parallel()
		clientConn, serverConn := net.Pipe()
		sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		defer sess.Close()
		defer serverConn.Close()

		var gotErr error
		for _, err := range sess.RoundTrip(t.Context(), nil) {
			gotErr = err
		}
		if gotErr == nil {
			t.Fatal("RoundTrip(nil) error = nil, want error")
		}
	})

	t.Run("AbandonRequest yields nothing and keeps session open", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
			return true, nil
		})
		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)

		for msg, err := range sess.RoundTrip(t.Context(), &ldap.AbandonRequest{MessageID: 999}) {
			t.Fatalf("RoundTrip(Abandon) yielded (%+v, %v), want nothing", msg, err)
		}

		client := &ldap.Client{Transport: sess}
		if got, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=a",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
		}); err != nil || !got {
			t.Fatalf("Compare after Abandon = (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("UnbindRequest closes session and yields nothing", func(t *testing.T) {
		t.Parallel()
		unbindSeen := make(chan struct{})
		mux := &ldap.ServeMux{}
		mux.HandleUnbind(func(_ context.Context, _ *ldap.UnbindRequest) {
			close(unbindSeen)
		})
		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)

		for msg, err := range sess.RoundTrip(t.Context(), &ldap.UnbindRequest{}) {
			t.Fatalf("RoundTrip(Unbind) yielded (%+v, %v), want nothing", msg, err)
		}
		select {
		case <-unbindSeen:
		case <-time.After(2 * time.Second):
			t.Fatal("server did not receive UnbindRequest")
		}
		select {
		case <-sess.Context().Done():
		default:
			t.Fatal("session Context not closed after RoundTrip(Unbind)")
		}
	})
}

func TestClientSession_NestedOpDuringSearch(t *testing.T) {
	t.Parallel()

	const total = 100
	mux := &ldap.ServeMux{}
	mux.HandleSearch(func(_ context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		for i := range total {
			if err := w.WriteEntry(&ldap.SearchResultEntry{
				ObjectName: "cn=entry-" + strconv.Itoa(i),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		return req.Entry == string(req.AVA.Value), nil
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	client := &ldap.Client{Transport: dialClientSession(t, ln)}

	var count int
	for entry, err := range client.Search(t.Context(), &ldap.SearchRequest{
		Filter: &filter.Present{Attribute: "objectClass"},
	}).Entries() {
		if err != nil {
			t.Fatalf("Entries() error at %d = %v", count, err)
		}
		ok, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: entry.ObjectName,
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte(entry.ObjectName)},
		})
		if err != nil || !ok {
			t.Fatalf("nested Compare(%q) = (%v, %v), want (true, nil)", entry.ObjectName, ok, err)
		}
		count++
	}
	if count != total {
		t.Fatalf("received %d entries, want %d", count, total)
	}
}

func TestClientSession_AbandonPrecedesExclusiveOnWire(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		exclusive func(ctx context.Context, sess *ldap.ClientSession) error
	}{
		"Bind": {
			exclusive: func(ctx context.Context, sess *ldap.ClientSession) error {
				return sess.SimpleBind(ctx, "cn=alice", []byte("pw"))
			},
		},
		"StartTLS": {
			exclusive: func(ctx context.Context, sess *ldap.ClientSession) error {
				return sess.StartTLS(ctx, &tls.Config{InsecureSkipVerify: true})
			},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for range 20 {
				clientConn, serverConn := net.Pipe()
				srv := ldap.NewConn(serverConn)

				const n = 4
				allComparesRead := make(chan struct{})
				wireErr := make(chan error, 1)
				go func() {
					defer serverConn.Close()
					compares := 0
					abandons := 0
					for {
						msg, err := srv.ReadMessage()
						if err != nil {
							wireErr <- nil
							return
						}
						switch op := msg.Op.(type) {
						case *ldap.CompareRequest:
							compares++
							if compares == n {
								close(allComparesRead)
							}
						case *ldap.AbandonRequest:
							abandons++
						case *ldap.BindRequest:
							if abandons != n {
								wireErr <- errors.New("BindRequest arrived before all Abandons")
								return
							}
							_ = srv.WriteMessage(ldap.Message{ID: msg.ID, Op: &ldap.BindResponse{}})
							wireErr <- nil
							return
						case *ldap.ExtendedRequest:
							if op.Name == ldap.OIDStartTLS {
								if abandons != n {
									wireErr <- errors.New("StartTLS arrived before all Abandons")
									return
								}
								_ = srv.WriteMessage(ldap.Message{
									ID: msg.ID,
									Op: &ldap.ExtendedResponse{Code: ldap.ResultProtocolError},
								})
								wireErr <- nil
								return
							}
						}
					}
				}()

				sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
				if err != nil {
					t.Fatalf("NewClientSession() error = %v", err)
				}
				client := &ldap.Client{Transport: sess}
				opCtx, cancelOps := context.WithCancel(t.Context())
				var wg sync.WaitGroup
				for range n {
					wg.Go(func() {
						_, _ = client.Compare(opCtx, &ldap.CompareRequest{
							Entry: "cn=a",
							AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
						})
					})
				}
				<-allComparesRead

				exclDone := make(chan struct{})
				go func() {
					defer close(exclDone)
					_ = tc.exclusive(t.Context(), sess)
				}()

				// Cancel in-flight ops; all Abandons must hit the wire before the exclusive op.
				cancelOps()
				wg.Wait()
				<-exclDone
				_ = sess.Close()
				if err := <-wireErr; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestClientSession_WriteCancelAndLockContention(t *testing.T) {
	t.Parallel()

	t.Run("cancel-only context interrupts blocked write and second caller honors timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			defer sess.Close()
			defer serverConn.Close()
			client := &ldap.Client{Transport: sess}

			ctx1, cancel1 := context.WithCancel(t.Context())
			err1Ch := make(chan error, 1)
			go func() {
				_, err := client.Compare(ctx1, &ldap.CompareRequest{
					Entry: "cn=a",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
				})
				err1Ch <- err
			}()
			synctest.Wait()

			// Second call with short timeout waiting on writeSem must fail with DeadlineExceeded.
			ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel2()
			_, err2 := client.Compare(ctx2, &ldap.CompareRequest{
				Entry: "cn=b",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("b")},
			})
			if !errors.Is(err2, context.DeadlineExceeded) {
				t.Fatalf("second Compare error = %v, want context.DeadlineExceeded", err2)
			}

			// Canceling first call interrupts the blocked write promptly.
			cancel1()
			if err1 := <-err1Ch; !errors.Is(err1, context.Canceled) {
				t.Fatalf("first Compare error = %v, want context.Canceled", err1)
			}
		})
	})

	t.Run("write deadline returns context.DeadlineExceeded", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			defer sess.Close()
			defer serverConn.Close()
			client := &ldap.Client{Transport: sess}

			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			_, err = client.Compare(ctx, &ldap.CompareRequest{
				Entry: "cn=a",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Compare error = %v, want context.DeadlineExceeded", err)
			}
		})
	})

	t.Run("TLS blocked write cancellation does not wait for close_notify", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer serverConn.Close()

			serverTLS := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			handshakeDone := make(chan error, 1)
			go func() {
				handshakeDone <- serverTLS.HandshakeContext(t.Context())
			}()

			clientTLS := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			sess, err := ldap.NewClientSession(t.Context(), clientTLS, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			defer sess.Close()
			if err := <-handshakeDone; err != nil {
				t.Fatalf("server HandshakeContext() error = %v", err)
			}

			// Server stops reading after handshake; blocked write must cancel
			// promptly without waiting 5s for TLS close_notify.
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			_, err = (&ldap.Client{Transport: sess}).Compare(ctx, &ldap.CompareRequest{
				Entry: "cn=a",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Compare error = %v, want context.DeadlineExceeded", err)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Errorf("Compare took %v, want < 1s (blocked on TLS close_notify)", elapsed)
			}
		})
	})

	t.Run("TLS Close on stalled peer does not wait for close_notify", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer serverConn.Close()

			serverTLS := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			handshakeDone := make(chan error, 1)
			go func() {
				handshakeDone <- serverTLS.HandshakeContext(t.Context())
			}()

			clientTLS := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			sess, err := ldap.NewClientSession(t.Context(), clientTLS, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			if err := <-handshakeDone; err != nil {
				t.Fatalf("server HandshakeContext() error = %v", err)
			}

			// Server stops reading; Close must give up after Unbind timeout
			// and abort the underlying conn without a 5s close_notify wait.
			start := time.Now()
			if err := sess.Close(); err != nil {
				t.Fatalf("Close() error = %v, want nil", err)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Errorf("Close() took %v, want < 1s (blocked on TLS close_notify)", elapsed)
			}
		})
	})

	t.Run("TLS Close while write is blocked aborts promptly", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer serverConn.Close()

			serverTLS := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			handshakeDone := make(chan error, 1)
			go func() {
				handshakeDone <- serverTLS.HandshakeContext(t.Context())
			}()

			clientTLS := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			sess, err := ldap.NewClientSession(t.Context(), clientTLS, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			if err := <-handshakeDone; err != nil {
				t.Fatalf("server HandshakeContext() error = %v", err)
			}

			writeDone := make(chan error, 1)
			go func() {
				_, err := (&ldap.Client{Transport: sess}).Compare(t.Context(), &ldap.CompareRequest{
					Entry: "cn=a",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
				})
				writeDone <- err
			}()
			synctest.Wait()

			start := time.Now()
			if err := sess.Close(); err != nil {
				t.Fatalf("Close() error = %v, want nil", err)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Errorf("Close() took %v, want < 1s", elapsed)
			}
			if err := <-writeDone; err == nil {
				t.Fatal("blocked Compare() error = nil, want error after Close()")
			}
		})
	})

	t.Run("TLS handshake in NewClientSession respects caller timeout", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer serverConn.Close()
			// Peer drains ClientHello bytes so write succeeds, then never sends ServerHello.
			go func() {
				buf := make([]byte, 4096)
				for {
					if _, err := serverConn.Read(buf); err != nil {
						return
					}
				}
			}()

			tc := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true})
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			_, err := ldap.NewClientSession(ctx, tc, nil)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("NewClientSession during stalled TLS handshake error = %v, want context.DeadlineExceeded", err)
			}
			if _, err := clientConn.Write([]byte("x")); err == nil {
				t.Fatal("clientConn still open after failed TLS handshake")
			}
		})
	})

	t.Run("write interruption does not leak context error to unrelated ops", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer serverConn.Close()
			srv := ldap.NewConn(serverConn)

			firstRead := make(chan struct{})
			go func() {
				// Read the first CompareRequest, then stop reading so the second write blocks.
				_, _ = srv.ReadMessage()
				close(firstRead)
			}()

			sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			defer sess.Close()
			client := &ldap.Client{Transport: sess}

			op1ErrCh := make(chan error, 1)
			go func() {
				_, err := client.Compare(context.Background(), &ldap.CompareRequest{
					Entry: "cn=first",
					AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
				})
				op1ErrCh <- err
			}()
			<-firstRead

			// Second op has a short timeout and blocks mid-write on the stalled pipe.
			ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel2()
			_, err2 := client.Compare(ctx2, &ldap.CompareRequest{
				Entry: "cn=second",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("b")},
			})
			if !errors.Is(err2, context.DeadlineExceeded) {
				t.Fatalf("second Compare error = %v, want context.DeadlineExceeded", err2)
			}

			// First op (whose own context is still active) must fail, but NOT with a context error.
			err1 := <-op1ErrCh
			if err1 == nil {
				t.Fatal("first Compare error = nil, want non-nil")
			}
			if errors.Is(err1, context.DeadlineExceeded) || errors.Is(err1, context.Canceled) {
				t.Fatalf("first Compare error = %v, must not match context error of unrelated op", err1)
			}
		})
	})
}

func TestClientSession_CancelStopsQueuedSearch(t *testing.T) {
	t.Parallel()

	abandoned := make(chan struct{})
	const burst = 200
	burstSent := make(chan struct{})

	mux := &ldap.ServeMux{}
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		for i := range burst {
			if err := w.WriteEntry(&ldap.SearchResultEntry{
				ObjectName: "cn=entry-" + strconv.Itoa(i),
			}); err != nil {
				return err
			}
		}
		close(burstSent)
		<-ctx.Done()
		if errors.Is(context.Cause(ctx), ldap.ErrRequestAbandoned) {
			close(abandoned)
		}
		return ctx.Err()
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	client := &ldap.Client{Transport: dialClientSession(t, ln)}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var seen int
	var gotErr error
	for _, err := range client.Search(ctx, &ldap.SearchRequest{
		Filter: &filter.Present{Attribute: "objectClass"},
	}).Entries() {
		if err != nil {
			gotErr = err
			break
		}
		seen++
		if seen == 5 {
			// Wait until the remaining 195 entries are queued before canceling.
			<-burstSent
			cancel()
		}
	}
	if !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("Entries() error = %v, want context.Canceled", gotErr)
	}
	if seen != 5 {
		t.Fatalf("Entries() yielded %d entries after cancel, want 5", seen)
	}
	select {
	case <-abandoned:
	case <-time.After(2 * time.Second):
		t.Fatal("queued search was not abandoned after context cancel")
	}
}

func TestClientSession_CanceledBeforeWriteKeepsSessionOpen(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleCompare(func(_ context.Context, _ *ldap.CompareRequest) (bool, error) {
		return true, nil
	})
	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()

	// Already-canceled AbandonRequest must not close the session.
	var abandonErr error
	for _, err := range sess.RoundTrip(canceled, &ldap.AbandonRequest{MessageID: 42}) {
		abandonErr = err
	}
	if !errors.Is(abandonErr, context.Canceled) {
		t.Fatalf("RoundTrip(Abandon, canceled) error = %v, want context.Canceled", abandonErr)
	}

	// Already-canceled StartTLS must not close the session.
	if err := sess.StartTLS(canceled, &tls.Config{InsecureSkipVerify: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("StartTLS(canceled) error = %v, want context.Canceled", err)
	}

	// Session must still work.
	if got, err := client.Compare(t.Context(), &ldap.CompareRequest{
		Entry: "cn=a",
		AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
	}); err != nil || !got {
		t.Fatalf("Compare after canceled ops = (%v, %v), want (true, nil)", got, err)
	}
}

func TestClientSession_BindCancelNeverLeavesAmbiguousSession(t *testing.T) {
	t.Parallel()

	for range 100 {
		clientConn, serverConn := net.Pipe()
		srv := ldap.NewConn(serverConn)
		gotReq := make(chan struct{})
		go func() {
			defer serverConn.Close()
			msg, err := srv.ReadMessage()
			if err != nil {
				return
			}
			close(gotReq)
			_ = srv.WriteMessage(ldap.Message{ID: msg.ID, Op: &ldap.BindResponse{}})
		}()

		sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-gotReq
			cancel()
		}()

		err = sess.SimpleBind(ctx, "cn=alice", []byte("pw"))
		if err != nil {
			// Request was written (gotReq closed), so an error must have closed
			// the session rather than leaving it open with the new identity.
			select {
			case <-sess.Context().Done():
			default:
				_ = sess.Close()
				t.Fatalf("SimpleBind returned %v after server received BindRequest, yet session remained open", err)
			}
		}
		_ = sess.Close()
	}
}

func TestClientSession_ImmediateDisconnectBeforeFirstOp(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
	if err != nil {
		t.Fatalf("NewClientSession() error = %v", err)
	}
	defer sess.Close()

	srv := ldap.NewConn(serverConn)
	go func() {
		defer serverConn.Close()
		_ = srv.WriteMessage(ldap.Message{
			ID: 0,
			Op: &ldap.ExtendedResponse{
				Code:              ldap.ResultUnavailable,
				DiagnosticMessage: "overloaded",
				Name:              ldap.OIDNoticeOfDisconnection,
			},
		})
	}()

	select {
	case <-sess.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Context() not canceled on immediate Notice of Disconnection")
	}
	cause, ok := errors.AsType[*ldap.Error](context.Cause(sess.Context()))
	if !ok || cause.Code != ldap.ResultUnavailable || cause.DiagnosticMessage != "overloaded" {
		t.Fatalf("context.Cause() = %v, want ResultUnavailable(overloaded)", context.Cause(sess.Context()))
	}
}

func TestClientSession_TerminateClosesNetConnWrapper(t *testing.T) {
	t.Parallel()
	cert := mustSelfSignedCert(t)

	cases := map[string]struct {
		useTLS bool
	}{
		"plain":     {useTLS: false},
		"below TLS": {useTLS: true},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				clientConn, serverConn := net.Pipe()
				wrapper := &netConnWrapper{Conn: clientConn}

				var conn net.Conn = wrapper
				var handshakeDone chan error
				if tc.useTLS {
					serverTLS := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
					handshakeDone = make(chan error, 1)
					go func() {
						handshakeDone <- serverTLS.HandshakeContext(t.Context())
					}()
					conn = tls.Client(wrapper, &tls.Config{InsecureSkipVerify: true})
				}

				sess, err := ldap.NewClientSession(t.Context(), conn, nil)
				if err != nil {
					_ = serverConn.Close()
					t.Fatalf("NewClientSession() error = %v", err)
				}
				if handshakeDone != nil {
					if err := <-handshakeDone; err != nil {
						_ = sess.Close()
						t.Fatalf("server HandshakeContext() error = %v", err)
					}
				}

				_ = serverConn.Close()
				<-sess.Context().Done()
				synctest.Wait()
				_ = sess.Close()

				if !wrapper.closed.Load() {
					t.Error("caller NetConn wrapper Close() was not called after peer disconnect")
				}
			})
		})
	}
}

// netConnWrapper wraps a net.Conn and exposes NetConn() to verify abortive
// close does not bypass caller-supplied wrappers.
type netConnWrapper struct {
	net.Conn
	closed atomic.Bool
}

func (w *netConnWrapper) NetConn() net.Conn { return w.Conn }

func (w *netConnWrapper) Close() error {
	w.closed.Store(true)
	return w.Conn.Close()
}
