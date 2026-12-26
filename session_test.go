package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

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

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.CompareRequest{Entry: "cn=a", AVA: ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")}},
	}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=b"}}); err != nil {
		t.Fatalf("WriteMessage(2) error = %v", err)
	}

	// Response 2 must arrive before response 1 (proving concurrent dispatch).
	respA, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(first) error = %v", err)
	}
	wantA := ldap.Message{
		ID:       2,
		Op:       &ldap.DelResponse{Code: ldap.ResultSuccess},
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

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte("pw")}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind) error = %v", err)
	}

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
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

func TestSession_ResponseWriterErrors(t *testing.T) {
	t.Parallel()

	var savedW ldap.ResponseWriter
	nilRespErr := make(chan error, 1)
	afterReturnErr := make(chan error, 1)

	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.ID {
			case 1:
				// Bind is synchronous, so ID 2 only runs after this handler and its cleanup complete.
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

	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(1) error = %v", err)
	}
	if err := <-nilRespErr; err == nil {
		t.Fatal("WriteResponse(nil) = nil, want error")
	}

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage(2) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(2) error = %v", err)
	}
	if err := <-afterReturnErr; err == nil {
		t.Fatal("WriteResponse after handler return = nil, want error")
	}
}

func TestSession_AbandonAndWait(t *testing.T) {
	t.Parallel()

	t.Run("AbandonDropsWriteAndReservesID", func(t *testing.T) {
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
			t.Fatalf("context.Cause(ctx) after Abandon = %v, want ErrRequestAbandoned", cause)
		}

		if err := <-writeErrCh; !errors.Is(err, ldap.ErrRequestAbandoned) {
			t.Fatalf("WriteResponse after abandon error = %v, want ErrRequestAbandoned", err)
		}

		// Keep release open until after reading the Notice so the abandoned handler
		// cannot finish before the server checks the in-flight table.
		defer close(release)
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=dup"}}); err != nil {
			t.Fatalf("WriteMessage(dup) error = %v", err)
		}
		assertDisconnectNotice(t, c, ldap.ResultProtocolError)
	})

	t.Run("AbandonUnknownAndSynchronousIgnored", func(t *testing.T) {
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

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage(Bind) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(Bind) error = %v", err)
		}
	})

	t.Run("AbandonAllAndWait", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		waitErrCh := make(chan error, 2)
		inFlightCh := make(chan int, 2)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					<-ctx.Done()
					if cause := context.Cause(ctx); !errors.Is(cause, ldap.ErrRequestAbandoned) {
						t.Errorf("context.Cause(ctx) after AbandonAll = %v, want ErrRequestAbandoned", cause)
					}
				case *ldap.BindRequest:
					if msg.ID == 1 {
						// WaitInFlight returns nil immediately when no async requests are in flight.
						waitErrCh <- sess.WaitInFlight(ctx)
						_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
						return
					}
					inFlightCh <- sess.InFlight()

					shortCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
					defer cancel()
					if err := sess.WaitInFlight(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("WaitInFlight(shortCtx) = %v, want DeadlineExceeded", err)
					}

					sess.AbandonAll()
					waitErrCh <- sess.WaitInFlight(ctx)
					inFlightCh <- sess.InFlight()
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage(idle Bind) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(idle Bind) error = %v", err)
		}
		if err := <-waitErrCh; err != nil {
			t.Fatalf("Wait() while idle error = %v", err)
		}

		if err := c.WriteMessage(ldap.Message{
			ID: 2,
			Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
		}); err != nil {
			t.Fatalf("WriteMessage(Search) error = %v", err)
		}
		<-searchStarted

		if err := c.WriteMessage(ldap.Message{
			ID: 3,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage(Bind) error = %v", err)
		}
		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(Bind) error = %v", err)
		}
		if resp.ID != 3 {
			t.Fatalf("Bind response ID = %d, want 3", resp.ID)
		}
		if err := <-waitErrCh; err != nil {
			t.Fatalf("Wait() after AbandonAll error = %v", err)
		}
		if before, after := <-inFlightCh, <-inFlightCh; before != 1 || after != 0 {
			t.Fatalf("InFlight before/after = (%d, %d), want (1, 0)", before, after)
		}
	})

	t.Run("WaitReturnsErrSessionClosed", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		releaseSearch := make(chan struct{})
		waitErrCh := make(chan error, 1)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					<-releaseSearch
				case *ldap.BindRequest:
					go func() {
						time.Sleep(15 * time.Millisecond)
						_ = sess.Close()
					}()
					waitErrCh <- sess.WaitInFlight(context.Background())
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))
		defer close(releaseSearch)

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
		}); err != nil {
			t.Fatalf("WriteMessage(Search) error = %v", err)
		}
		<-searchStarted

		if err := c.WriteMessage(ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage(Bind) error = %v", err)
		}

		if err := <-waitErrCh; !errors.Is(err, ldap.ErrSessionClosed) {
			t.Fatalf("WaitInFlight() on closed session = %v, want ErrSessionClosed", err)
		}
	})

	t.Run("WaitInFlightNonSynchronousRejected", func(t *testing.T) {
		t.Parallel()

		waitErrCh := make(chan error, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				waitErrCh <- ldap.SessionFromContext(ctx).WaitInFlight(ctx)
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
		if err := <-waitErrCh; err == nil {
			t.Fatal("non-synchronous WaitInFlight error = nil, want error")
		}
	})
}

func TestSession_Upgrade(t *testing.T) {
	t.Parallel()

	t.Run("StartTLSAndNonSynchronousRejected", func(t *testing.T) {
		t.Parallel()

		cert := mustSelfSignedCert(t)
		serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
		clientTLS := &tls.Config{InsecureSkipVerify: true}

		nonSyncErrCh := make(chan error, 1)
		tlsActiveCh := make(chan bool, 1)

		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch op := msg.Op.(type) {
				case *ldap.DelRequest:
					nonSyncErrCh <- sess.Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil })
					_, active := sess.TLSConnectionState()
					tlsActiveCh <- active
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				case *ldap.ExtendedRequest:
					if op.Name == ldap.OIDStartTLS {
						if _, active := sess.TLSConnectionState(); active {
							t.Error("TLS should not be active before StartTLS")
						}
						if err := w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess}); err != nil {
							t.Errorf("WriteResponse(StartTLS) error = %v", err)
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
		c := dialServer(t, startServer(t, srv))

		// Upgrade outside a synchronous request fails.
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=before"}}); err != nil {
			t.Fatalf("WriteMessage(1) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(1) error = %v", err)
		}
		if err := <-nonSyncErrCh; err == nil {
			t.Fatal("non-synchronous Upgrade error = nil, want error")
		}
		if <-tlsActiveCh {
			t.Fatal("TLS should be false before StartTLS")
		}

		// StartTLS upgrades the session to TLS.
		if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}}); err != nil {
			t.Fatalf("WriteMessage(StartTLS) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(StartTLS) error = %v", err)
		}
		if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
			tc := tls.Client(nc, clientTLS)
			return tc, tc.HandshakeContext(t.Context())
		}); err != nil {
			t.Fatalf("client Upgrade() error = %v", err)
		}

		// Subsequent request runs over TLS with TLSConnectionState populated.
		if err := c.WriteMessage(ldap.Message{ID: 3, Op: &ldap.DelRequest{Entry: "cn=after"}}); err != nil {
			t.Fatalf("WriteMessage(3) error = %v", err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage(3) error = %v", err)
		}
		if err := <-nonSyncErrCh; err == nil {
			t.Fatal("post-TLS non-synchronous Upgrade error = nil, want error")
		}
		if !<-tlsActiveCh {
			t.Fatal("TLSConnectionState should be active after StartTLS")
		}
	})

	t.Run("FailureClosesSession", func(t *testing.T) {
		t.Parallel()

		sentinel := errors.New("handshake failed")
		cases := map[string]struct {
			fn      func(net.Conn) (net.Conn, error)
			wantErr error
		}{
			"ErrorReturned": {
				fn:      func(net.Conn) (net.Conn, error) { return nil, sentinel },
				wantErr: sentinel,
			},
			"NilConnReturned": {
				fn: func(net.Conn) (net.Conn, error) { return nil, nil },
			},
		}

		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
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

				if err := c.WriteMessage(ldap.Message{
					ID: 1,
					Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
				}); err != nil {
					t.Fatalf("WriteMessage(StartTLS) error = %v", err)
				}
				if _, err := c.ReadMessage(); err != nil {
					t.Fatalf("ReadMessage(StartTLS) error = %v", err)
				}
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
	})

	t.Run("NilFuncPanicsAndClosedSessionFails", func(t *testing.T) {
		t.Parallel()

		closedErrCh := make(chan error, 1)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, _ ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				assertPanics(t, func() { _ = sess.Upgrade(nil) })
				_ = sess.Close()
				closedErrCh <- sess.Upgrade(func(nc net.Conn) (net.Conn, error) { return nc, nil })
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		if err := <-closedErrCh; !errors.Is(err, ldap.ErrSessionClosed) {
			t.Fatalf("Upgrade() on closed session = %v, want ErrSessionClosed", err)
		}
	})
}

func TestSession_NotifyDisconnectClose(t *testing.T) {
	t.Parallel()

	postCloseErrs := make(chan [2]error, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			switch msg.ID {
			case 1:
				if err := sess.Notify(nil); err == nil {
					t.Error("Notify(nil) = nil, want error")
				}
				if err := sess.Notify(&ldap.ExtendedResponse{
					Code: ldap.ResultSuccess,
					Name: "1.2.3.4",
				}); err != nil {
					t.Errorf("Notify() error = %v", err)
				}
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			case 2:
				if err := sess.Disconnect(ldap.ResultUnavailable, "maintenance"); err != nil {
					t.Errorf("Disconnect() error = %v", err)
				}
				// Repeat Disconnect returns ErrSessionClosed; Close is an idempotent no-op.
				if err := sess.Disconnect(ldap.ResultUnavailable, "again"); !errors.Is(err, ldap.ErrSessionClosed) {
					t.Errorf("second Disconnect() error = %v, want ErrSessionClosed", err)
				}
				if err := sess.Close(); err != nil {
					t.Errorf("Close() after Disconnect error = %v", err)
				}
				postCloseErrs <- [2]error{
					w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess}),
					sess.Notify(&ldap.ExtendedResponse{Code: ldap.ResultSuccess}),
				}
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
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

	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=y"}}); err != nil {
		t.Fatalf("WriteMessage(2) error = %v", err)
	}
	assertDisconnectNotice(t, c, ldap.ResultUnavailable)

	errs := <-postCloseErrs
	if !errors.Is(errs[0], ldap.ErrSessionClosed) {
		t.Fatalf("WriteResponse after Disconnect = %v, want ErrSessionClosed", errs[0])
	}
	if !errors.Is(errs[1], ldap.ErrSessionClosed) {
		t.Fatalf("Notify after Disconnect = %v, want ErrSessionClosed", errs[1])
	}
}

func TestSession_ProtocolErrors(t *testing.T) {
	t.Parallel()

	singleMsgCases := map[string]func(t *testing.T, raw net.Conn){
		"MalformedBER": func(t *testing.T, raw net.Conn) {
			_, _ = raw.Write(mustHex(t, "04 03 66 6f 6f"))
		},
		"ZeroMessageID": func(_ *testing.T, raw net.Conn) {
			_ = ldap.NewConn(raw).WriteMessage(ldap.Message{ID: 0, Op: &ldap.DelRequest{Entry: "cn=x"}})
		},
	}
	for name, send := range singleMsgCases {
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

		if err := c.WriteMessage(ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=a"}}); err != nil {
			t.Fatalf("WriteMessage(first) error = %v", err)
		}
		<-started

		if err := c.WriteMessage(ldap.Message{ID: 7, Op: &ldap.DelRequest{Entry: "cn=b"}}); err != nil {
			t.Fatalf("WriteMessage(dup) error = %v", err)
		}
		assertDisconnectNotice(t, c, ldap.ResultProtocolError)
	})
}

func TestSession_MaxMessageSize(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		SessionLimits: func(s *ldap.Session) ldap.Limits {
			if s.AuthzID().IsAnonymous() {
				return ldap.Limits{MaxMessageSize: 16}
			}
			return ldap.Limits{MaxMessageSize: -1}
		},
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.Op.(type) {
			case *ldap.BindRequest:
				ldap.SessionFromContext(ctx).SetAuthzID(ldap.UserAuthzID("alice"))
				_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
			case *ldap.DelRequest:
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}
		}),
	}
	ln := startServer(t, srv)

	// Anonymous oversized message is rejected with Notice of Disconnection.
	// Write asynchronously because net.Pipe is unbuffered and the server rejects
	// the header before reading the body.
	c1 := dialServer(t, ln)
	go func() {
		_ = c1.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.DelRequest{Entry: "cn=this-dn-exceeds-sixteen-bytes,dc=example,dc=com"},
		})
	}()
	assertDisconnectNotice(t, c1, ldap.ResultProtocolError)

	// After authenticating, the negative MaxMessageSize disables the limit.
	c2 := dialServer(t, ln)
	if err := c2.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
	}); err != nil {
		t.Fatalf("WriteMessage(Bind) error = %v", err)
	}
	if _, err := c2.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Bind) error = %v", err)
	}
	if err := c2.WriteMessage(ldap.Message{
		ID: 2,
		Op: &ldap.DelRequest{Entry: "cn=this-dn-exceeds-sixteen-bytes,dc=example,dc=com"},
	}); err != nil {
		t.Fatalf("WriteMessage(large after bind) error = %v", err)
	}
	if _, err := c2.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(large after bind) error = %v", err)
	}
}

func TestSession_DynamicLimitsAfterAsyncHandler(t *testing.T) {
	t.Parallel()

	var maxSize atomic.Int64
	maxSize.Store(32)
	var idleNs atomic.Int64

	srv := &ldap.Server{
		SessionLimits: func(*ldap.Session) ldap.Limits {
			return ldap.Limits{
				MaxMessageSize: int(maxSize.Load()),
				IdleTimeout:    time.Duration(idleNs.Load()),
			}
		},
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			switch msg.Op.(type) {
			case *ldap.ModifyRequest:
				// Simulate an async config update finishing while the read loop is waiting in Peek.
				time.Sleep(15 * time.Millisecond)
				maxSize.Store(4096)
				_ = w.WriteResponse(&ldap.ModifyResponse{Code: ldap.ResultSuccess})
			case *ldap.DelRequest:
				time.Sleep(15 * time.Millisecond)
				idleNs.Store(int64(40 * time.Millisecond))
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.ModifyRequest{Object: "cn=config"}}); err != nil {
		t.Fatalf("WriteMessage(Modify) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(Modify) error = %v", err)
	}

	// Next message immediately uses the raised MaxMessageSize.
	if err := c.WriteMessage(ldap.Message{
		ID: 2,
		Op: &ldap.DelRequest{Entry: "cn=this-dn-exceeds-sixteen-bytes,dc=example,dc=com"},
	}); err != nil {
		t.Fatalf("WriteMessage(large Del) error = %v", err)
	}
	if _, err := c.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage(large Del) error = %v", err)
	}

	// Newly enabled IdleTimeout takes effect once the async Del finishes.
	assertDisconnectNotice(t, c, ldap.ResultUnavailable)
}

func TestSession_MaxPending(t *testing.T) {
	t.Parallel()

	started := make(chan ldap.MessageID, 4)

	srv := &ldap.Server{
		DisableProtocolDefaults: true,
		SessionLimits: func(*ldap.Session) ldap.Limits {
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
				// WaitInFlight ensures the abandoned request finishes before the next message is read.
				_ = sess.WaitInFlight(ctx)
			}
		}),
	}
	c := dialServer(t, startServer(t, srv))

	// Fill the single pending slot.
	if err := c.WriteMessage(ldap.Message{
		ID: 1,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(1) error = %v", err)
	}
	<-started

	// Synchronous Abandon does not count toward MaxPending and frees the slot.
	if err := c.WriteMessage(ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}}); err != nil {
		t.Fatalf("WriteMessage(Abandon) error = %v", err)
	}

	// Refill the slot, then exceed MaxPending.
	if err := c.WriteMessage(ldap.Message{
		ID: 3,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(3) error = %v", err)
	}
	<-started

	if err := c.WriteMessage(ldap.Message{
		ID: 4,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	}); err != nil {
		t.Fatalf("WriteMessage(4) error = %v", err)
	}
	assertDisconnectNotice(t, c, ldap.ResultUnavailable)
}

func TestSession_IdleTimeout(t *testing.T) {
	t.Parallel()

	t.Run("DisconnectsWhenIdle", func(t *testing.T) {
		t.Parallel()

		srv := &ldap.Server{
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{IdleTimeout: 40 * time.Millisecond}
			},
		}
		c := dialServer(t, startServer(t, srv))
		assertDisconnectNotice(t, c, ldap.ResultUnavailable)
	})

	t.Run("NotIdleWhileInFlightThenTimesOutAfterCompletion", func(t *testing.T) {
		t.Parallel()

		started := make(chan struct{})
		release := make(chan struct{})

		srv := &ldap.Server{
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{IdleTimeout: 50 * time.Millisecond}
			},
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				close(started)
				<-release
				_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))

		if err := c.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
		}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		<-started

		// Hold the request open longer than IdleTimeout; session must stay alive.
		time.Sleep(100 * time.Millisecond)
		close(release)

		resp, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(SearchResultDone) error = %v", err)
		}
		if resp.ID != 1 {
			t.Fatalf("response ID = %d, want 1", resp.ID)
		}

		// Once no requests are in flight, IdleTimeout must fire.
		assertDisconnectNotice(t, c, ldap.ResultUnavailable)
	})
}

func TestSession_ReadTimeout(t *testing.T) {
	t.Parallel()

	srv := &ldap.Server{
		SessionLimits: func(*ldap.Session) ldap.Limits {
			return ldap.Limits{
				IdleTimeout: -1,
				ReadTimeout: 40 * time.Millisecond,
			}
		},
	}
	ln := startServer(t, srv)

	raw := ln.Dial()
	defer raw.Close()

	// Send only the first few bytes of a message, then stall.
	go func() {
		_, _ = raw.Write(mustHex(t, "30 0c 02 01"))
	}()

	assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultUnavailable)
}

func TestSession_WriteTimeout(t *testing.T) {
	t.Parallel()

	writeErrCh := make(chan error, 1)
	srv := &ldap.Server{
		SessionLimits: func(*ldap.Session) ldap.Limits {
			return ldap.Limits{WriteTimeout: 40 * time.Millisecond}
		},
		Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			writeErrCh <- w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))

	// Write a request, then never read the response so net.Pipe Write blocks.
	if err := c.WriteMessage(ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}}); err != nil {
		t.Fatalf("WriteMessage() error = %v", err)
	}

	if err := <-writeErrCh; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("WriteResponse() error = %v, want os.ErrDeadlineExceeded", err)
	}
}
