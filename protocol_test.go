package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestProtocolDefaults_NonRequestDisconnects(t *testing.T) {
	t.Parallel()

	tests := map[string]func(t *testing.T, raw net.Conn){
		"ResponseOp": func(_ *testing.T, raw net.Conn) {
			_ = ldap.NewConn(raw).WriteMessage(ldap.Message{
				ID: 1,
				Op: &ldap.BindResponse{Code: ldap.ResultSuccess},
			})
		},
		"UnknownOp": func(_ *testing.T, raw net.Conn) {
			// LDAPMessage { messageID 1, [APPLICATION 29] "" } decodes with Op == nil.
			_, _ = raw.Write([]byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x5d, 0x00})
		},
	}

	for name, send := range tests {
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

	mustWrite(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
	})
	<-started

	mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})
	if cause := <-abandonedCause; !errors.Is(cause, ldap.ErrRequestAbandoned) {
		t.Fatalf("context.Cause(ctx) = %v, want ErrRequestAbandoned", cause)
	}
	if got := <-abandonSeen; got != 1 {
		t.Fatalf("handler saw AbandonRequest.MessageID = %d, want 1", got)
	}

	t.Run("CriticalControlIgnored", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		releaseSearch := make(chan struct{})
		var abandonCalled atomic.Bool

		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				switch msg.Op.(type) {
				case *ldap.SearchRequest:
					close(searchStarted)
					select {
					case <-releaseSearch:
						_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
					case <-ctx.Done():
					}
				case *ldap.AbandonRequest:
					abandonCalled.Store(true)
				case *ldap.DelRequest:
					close(releaseSearch)
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
		})
		<-searchStarted

		// Abandon with critical control must not cancel the search or call next.
		mustWrite(t, c, ldap.Message{
			ID:       2,
			Op:       &ldap.AbandonRequest{MessageID: 1},
			Controls: []ldap.Control{{Type: "1.2.3.4", Critical: true}},
		})
		// A subsequent synchronous-ordered request proves the Abandon was already processed.
		mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.DelRequest{Entry: "cn=x"}})

		seen := make(map[ldap.MessageID]ldap.Operation, 2)
		for range 2 {
			msg := mustRead(t, c)
			seen[msg.ID] = msg.Op
		}
		if sr, ok := seen[1].(*ldap.SearchResultDone); !ok || sr.Code != ldap.ResultSuccess {
			t.Fatalf("search response = %#v, want ResultSuccess (not abandoned)", seen[1])
		}
		if dr, ok := seen[3].(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
			t.Fatalf("del response = %#v, want ResultSuccess", seen[3])
		}
		if abandonCalled.Load() {
			t.Fatal("AbandonRequest with critical control reached next handler")
		}
	})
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

	mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}})
	if err := <-unbindCtxErr; err != nil {
		t.Fatalf("ctx.Err() inside Unbind handler = %v, want nil", err)
	}
	if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadMessage after Unbind error = %v, want io.EOF", err)
	}
}

func TestProtocolDefaults_Bind(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sendBind         func(t *testing.T, c *ldap.Conn)
		wantCode         ldap.ResultCode
		wantNextCalled   bool
		wantFinalAuthzID ldap.AuthzID
	}{
		"Version3ResetsAndDelegates": {
			sendBind: func(t *testing.T, c *ldap.Conn) {
				t.Helper()
				mustWrite(t, c, ldap.Message{
					ID: 3,
					Op: &ldap.BindRequest{Version: 3, Name: "cn=bob", Authentication: &ldap.SimpleAuth{}},
				})
			},
			wantCode:         ldap.ResultSuccess,
			wantNextCalled:   true,
			wantFinalAuthzID: ldap.DNAuthzID(ldap.MustParseDN("cn=bob")),
		},
		"NonVersion3RejectsAndResets": {
			sendBind: func(t *testing.T, c *ldap.Conn) {
				t.Helper()
				mustWrite(t, c, ldap.Message{
					ID: 3,
					Op: &ldap.BindRequest{Version: 2, Name: "cn=bob", Authentication: &ldap.SimpleAuth{}},
				})
			},
			wantCode:         ldap.ResultProtocolError,
			wantNextCalled:   false,
			wantFinalAuthzID: ldap.AuthzID{},
		},
		"UnknownAuthMethodRejectsAndResets": {
			sendBind: func(t *testing.T, c *ldap.Conn) {
				t.Helper()
				// BindRequest with version 3, empty DN, and unknown auth choice [7] "".
				if _, err := c.NetConn().Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x03, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x87, 0x00}); err != nil {
					t.Fatalf("Write() error = %v", err)
				}
			},
			wantCode:         ldap.ResultAuthMethodNotSupported,
			wantNextCalled:   false,
			wantFinalAuthzID: ldap.AuthzID{},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			searchStarted := make(chan struct{})
			searchDone := make(chan error, 1)
			var nextCalled atomic.Bool
			inFlightAtBind := make(chan int, 1)
			authzAtBind := make(chan ldap.AuthzID, 1)
			finalAuthz := make(chan ldap.AuthzID, 1)

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					sess := ldap.SessionFromContext(ctx)
					switch op := msg.Op.(type) {
					case *ldap.BindRequest:
						if msg.ID == 1 {
							sess.SetAuthzID(ldap.DNAuthzID(ldap.MustParseDN("cn=alice")))
							_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
							return
						}
						nextCalled.Store(true)
						inFlightAtBind <- sess.InFlight()
						authzAtBind <- sess.AuthzID()
						sess.SetAuthzID(ldap.DNAuthzID(ldap.MustParseDN(op.Name)))
						_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
					case *ldap.SearchRequest:
						close(searchStarted)
						<-ctx.Done()
						searchDone <- context.Cause(ctx)
					case *ldap.DelRequest:
						finalAuthz <- sess.AuthzID()
						_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			// Establish an initial identity and an in-flight search.
			roundTrip(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3, Name: "cn=alice", Authentication: &ldap.SimpleAuth{}},
			})
			mustWrite(t, c, ldap.Message{
				ID: 2,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-searchStarted

			// Send the Bind under test.
			tc.sendBind(t, c)
			resp := mustRead(t, c)
			br, ok := resp.Op.(*ldap.BindResponse)
			if !ok || br.Code != tc.wantCode {
				t.Fatalf("Bind response = %#v, want code %v", resp.Op, tc.wantCode)
			}
			if cause := <-searchDone; !errors.Is(cause, ldap.ErrRequestAbandoned) {
				t.Fatalf("in-flight search cause = %v, want ErrRequestAbandoned", cause)
			}
			if nextCalled.Load() != tc.wantNextCalled {
				t.Fatalf("next handler called = %t, want %t", nextCalled.Load(), tc.wantNextCalled)
			}
			if tc.wantNextCalled {
				if n := <-inFlightAtBind; n != 0 {
					t.Fatalf("InFlight inside Bind handler = %d, want 0", n)
				}
				if got := <-authzAtBind; !got.IsAnonymous() {
					t.Fatalf("AuthzID inside Bind handler = %q, want anonymous", got)
				}
			}

			// Verify resulting session identity.
			roundTrip(t, c, ldap.Message{ID: 4, Op: &ldap.DelRequest{Entry: "cn=x"}})
			if got := <-finalAuthz; got != tc.wantFinalAuthzID {
				t.Fatalf("AuthzID after Bind = %q, want %q", got, tc.wantFinalAuthzID)
			}
		})
	}
}

func TestProtocolDefaults_StartTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}

	rejected := map[string]struct {
		tlsCfg   *tls.Config
		startTLS *ldap.ExtendedRequest
		controls []ldap.Control
		inFlight bool
		preTLS   bool
		wantCode ldap.ResultCode
		wantName ldap.OID
	}{
		"NotConfigured": {
			tlsCfg:   nil,
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			wantCode: ldap.ResultProtocolError,
		},
		"WithoutCertSource": {
			tlsCfg:   &tls.Config{MinVersion: tls.VersionTLS13},
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			wantCode: ldap.ResultProtocolError,
		},
		"CriticalControl": {
			tlsCfg:   serverTLS.Clone(),
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			controls: []ldap.Control{{Type: "1.2.3.4", Critical: true}},
			wantCode: ldap.ResultUnavailableCriticalExtension,
			wantName: ldap.OIDStartTLS,
		},
		"RequestHasValue": {
			tlsCfg:   serverTLS.Clone(),
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS, Value: []byte{}},
			wantCode: ldap.ResultProtocolError,
			wantName: ldap.OIDStartTLS,
		},
		"InFlightOperation": {
			tlsCfg:   serverTLS.Clone(),
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			inFlight: true,
			wantCode: ldap.ResultOperationsError,
			wantName: ldap.OIDStartTLS,
		},
		"AlreadyActive": {
			tlsCfg:   serverTLS.Clone(),
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			preTLS:   true,
			wantCode: ldap.ResultOperationsError,
			wantName: ldap.OIDStartTLS,
		},
		"AlreadyActiveWithCriticalControl": {
			tlsCfg:   serverTLS.Clone(),
			startTLS: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			controls: []ldap.Control{{Type: "1.2.3.4", Critical: true}},
			preTLS:   true,
			wantCode: ldap.ResultUnavailableCriticalExtension,
			wantName: ldap.OIDStartTLS,
		},
	}

	for name, tc := range rejected {
		t.Run("Rejected/"+name, func(t *testing.T) {
			t.Parallel()

			started := make(chan struct{})
			release := make(chan struct{})
			var extCalled atomic.Bool

			srv := &ldap.Server{
				TLSConfig: tc.tlsCfg,
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					switch msg.Op.(type) {
					case *ldap.ExtendedRequest:
						extCalled.Store(true)
					case *ldap.SearchRequest:
						close(started)
						<-release
						_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
					case *ldap.DelRequest:
						_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			defer close(release)

			var c *ldap.Conn
			if tc.preTLS {
				ln := newPipeListener()
				serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
				c = dialTLSServer(t, ln)
			} else {
				c = dialServer(t, startServer(t, srv))
			}

			if tc.inFlight {
				mustWrite(t, c, ldap.Message{
					ID: 1,
					Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
				})
				<-started
			}

			resp := roundTrip(t, c, ldap.Message{ID: 2, Op: tc.startTLS, Controls: tc.controls})
			er, ok := resp.Op.(*ldap.ExtendedResponse)
			if !ok || er.Code != tc.wantCode || er.Name != tc.wantName {
				t.Fatalf("StartTLS response = %#v, want code %v with Name %q", resp.Op, tc.wantCode, tc.wantName)
			}
			if extCalled.Load() {
				t.Fatal("StartTLS reached inner handler")
			}

			// Session remains usable after rejected StartTLS.
			roundTrip(t, c, ldap.Message{ID: 3, Op: &ldap.DelRequest{Entry: "cn=x"}})
		})
	}

	t.Run("Success", func(t *testing.T) {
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

		resp := roundTrip(t, c, ldap.Message{
			ID:       1,
			Op:       &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
			Controls: []ldap.Control{{Type: "1.2.3.4", Critical: false}},
		})
		er, ok := resp.Op.(*ldap.ExtendedResponse)
		if !ok || er.Code != ldap.ResultSuccess || er.Name != ldap.OIDStartTLS {
			t.Fatalf("StartTLS response = %#v, want ResultSuccess with OIDStartTLS", resp.Op)
		}

		upgradeClientTLS(t, c)
		roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
		if !<-tlsActive {
			t.Fatal("TLSConnectionState was false after StartTLS")
		}
	})

	t.Run("HandshakeFailureClosesSession", func(t *testing.T) {
		t.Parallel()

		logger, logBuf := newTestLogger()
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			ErrorLog:  logger,
		}
		c := dialServer(t, startServer(t, srv))

		roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		})

		_, _ = c.NetConn().Write([]byte("not a TLS ClientHello\r\n"))
		if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("ReadMessage after failed StartTLS handshake = %v, want io.EOF", err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if logBuf.Len() == 0 {
			t.Fatal("expected StartTLS handshake failure to be logged to ErrorLog")
		}
	})

	t.Run("PipelinedPlaintextRejected", func(t *testing.T) {
		t.Parallel()

		var delCalled atomic.Bool
		srv := &ldap.Server{
			TLSConfig: serverTLS.Clone(),
			ErrorLog:  slog.New(slog.DiscardHandler),
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				if _, ok := msg.Op.(*ldap.DelRequest); ok {
					delCalled.Store(true)
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		ln := startServer(t, srv)
		raw := ln.Dial()
		defer raw.Close()
		c := ldap.NewConn(raw)

		startTLSBytes, err := ber.Marshal(ldap.Message{
			ID: 1,
			Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		}, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(StartTLS) error = %v", err)
		}
		delBytes, err := ber.Marshal(ldap.Message{
			ID: 2,
			Op: &ldap.DelRequest{Entry: "cn=injected"},
		}, ldap.EncodingOptions)
		if err != nil {
			t.Fatalf("Marshal(Del) error = %v", err)
		}

		// Pipeline a plaintext DelRequest immediately behind StartTLS without waiting.
		go func() {
			_, _ = raw.Write(append(startTLSBytes, delBytes...))
		}()

		resp := mustRead(t, c)
		if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess {
			t.Fatalf("StartTLS response = %#v, want ResultSuccess", resp.Op)
		}
		if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("ReadMessage after pipelined plaintext = %v, want io.EOF", err)
		}
		if err := srv.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown() error = %v", err)
		}
		if delCalled.Load() {
			t.Fatal("pipelined plaintext DelRequest reached handler")
		}
	})

	t.Run("AfterFinalResponse", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			releaseSearch := make(chan struct{})
			tlsAfterCh := make(chan bool, 1)

			srv := &ldap.Server{
				TLSConfig: serverTLS.Clone(),
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
					switch msg.Op.(type) {
					case *ldap.SearchRequest:
						_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
						<-releaseSearch
					case *ldap.DelRequest:
						_, active := ldap.SessionFromContext(ctx).TLSConnectionState()
						tlsAfterCh <- active
						_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			resp := roundTrip(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "objectClass"}},
			})
			if sr, ok := resp.Op.(*ldap.SearchResultDone); !ok || sr.Code != ldap.ResultSuccess {
				t.Fatalf("Search response = %#v, want SearchResultDone(ResultSuccess)", resp.Op)
			}

			// Send StartTLS immediately while the search handler is still unwinding.
			startTLSRespCh := make(chan ldap.Message, 1)
			go func() {
				startTLSRespCh <- roundTrip(t, c, ldap.Message{
					ID: 2,
					Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
				})
			}()
			synctest.Wait()

			select {
			case early := <-startTLSRespCh:
				t.Fatalf("StartTLS responded before unwinding handler exited: %#v", early)
			default:
			}

			close(releaseSearch)

			startTLSResp := <-startTLSRespCh
			if er, ok := startTLSResp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess || er.Name != ldap.OIDStartTLS {
				t.Fatalf("StartTLS response = %#v, want ResultSuccess with OIDStartTLS", startTLSResp.Op)
			}
			upgradeClientTLS(t, c)

			delResp := roundTrip(t, c, ldap.Message{ID: 3, Op: &ldap.DelRequest{Entry: "cn=after"}})
			if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
				t.Fatalf("Del after StartTLS = %#v, want ResultSuccess", delResp.Op)
			}
			if !<-tlsAfterCh {
				t.Fatal("TLSConnectionState was false after StartTLS")
			}
		})
	})
}

func TestProtocolDefaults_Middleware(t *testing.T) {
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
	resp := roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 2, Authentication: &ldap.SimpleAuth{}},
	})
	if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultProtocolError {
		t.Fatalf("Bind v2 response = %#v, want ResultProtocolError", resp.Op)
	}

	// Normal request passes through outer -> ProtocolDefaults -> inner.
	roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})

	if id1, id2 := <-seenOuter, <-seenOuter; id1 != 1 || id2 != 2 {
		t.Fatalf("outer saw IDs (%d, %d), want (1, 2)", id1, id2)
	}
	if id := <-seenInner; id != 2 {
		t.Fatalf("inner saw ID %d, want 2", id)
	}
}

func TestProtocolDefaults_NilNext(t *testing.T) {
	t.Parallel()

	assertPanics(t, func() {
		ldap.ProtocolDefaults(nil)
	})
}
