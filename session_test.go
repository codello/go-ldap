package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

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

func TestSession_Abandon(t *testing.T) {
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

func TestSession_WaitHandlers(t *testing.T) {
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

func TestSession_Upgrade(t *testing.T) {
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
			upgradeClientTLS(t, c)

			roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=after"}})
			if !<-tlsActiveCh {
				t.Fatal("TLSConnectionState was false after Upgrade")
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
			if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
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
			if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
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

func TestSession_Notify(t *testing.T) {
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

func TestSession_Disconnect(t *testing.T) {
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

func TestSession_Close(t *testing.T) {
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

func TestSession_ProtocolErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T, raw net.Conn){
		"MalformedBER": func(_ *testing.T, raw net.Conn) {
			_, _ = raw.Write([]byte{0x04, 0x03, 'f', 'o', 'o'})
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
