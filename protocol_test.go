package ldap_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestProtocolDefaults_NonRequestDisconnects(t *testing.T) {
	t.Parallel()

	tests := map[string][]byte{
		"BindResponse":     {0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00},
		"UnknownOperation": {0x30, 0x05, 0x02, 0x01, 0x01, 0x5d, 0x00}, // [APPLICATION 29]
	}
	for name, wire := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := &ldap.Server{
				Handler: ldap.HandlerFunc(func(context.Context, ldap.ResponseWriter, ldap.Message) {
					t.Error("handler was called for non-request operation")
				}),
			}
			raw := startServer(t, srv).dial(t)
			defer raw.Close()

			go func() { _, _ = raw.Write(wire) }()
			assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultProtocolError)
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

		seen := make(map[ldap.MessageID]ldap.ProtocolOp, 2)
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
		bind             []byte // BindRequest with message ID 3
		wantCode         ldap.ResultCode
		wantNextCalled   bool
		wantFinalAuthzID ldap.AuthzID
	}{
		"Version3": {
			bind:             []byte{0x30, 0x12, 0x02, 0x01, 0x03, 0x60, 0x0d, 0x02, 0x01, 0x03, 0x04, 0x06, 'c', 'n', '=', 'b', 'o', 'b', 0x80, 0x00},
			wantCode:         ldap.ResultSuccess,
			wantNextCalled:   true,
			wantFinalAuthzID: ldap.DNAuthzID(ldap.MustParseDN("cn=bob")),
		},
		"Version2": {
			bind:     []byte{0x30, 0x12, 0x02, 0x01, 0x03, 0x60, 0x0d, 0x02, 0x01, 0x02, 0x04, 0x06, 'c', 'n', '=', 'b', 'o', 'b', 0x80, 0x00},
			wantCode: ldap.ResultProtocolError,
		},
		"UnknownAuthMethod": { // authentication [7]
			bind:     []byte{0x30, 0x0c, 0x02, 0x01, 0x03, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x87, 0x00},
			wantCode: ldap.ResultAuthMethodNotSupported,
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
			if _, err := c.NetConn().Write(tc.bind); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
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
		raw := ln.dial(t)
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
			srv := &ldap.Server{
				TLSConfig: serverTLS.Clone(),
				Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
					select {
					case <-time.After(time.Second):
					case <-ctx.Done():
					}
				}),
			}
			c := dialServer(t, startServer(t, srv))
			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

			// StartTLS must wait until the handler returns.
			start := time.Now()
			resp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}})
			if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess {
				t.Errorf("StartTLS response = %#v, want ResultSuccess", resp.Op)
			}
			if elapsed := time.Since(start); elapsed != time.Second {
				t.Errorf("StartTLS response after %v, want 1s", elapsed)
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

func TestProtocolDefaults_SASLState(t *testing.T) {
	t.Parallel()

	t.Run("PreservedOnInProgressAndClearedOnSuccess", func(t *testing.T) {
		t.Parallel()

		var seenStates []any
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				req, ok := msg.Op.(*ldap.BindRequest)
				if !ok {
					return
				}
				sess := ldap.SessionFromContext(ctx)
				_, st := sess.SASLState()
				seenStates = append(seenStates, st)

				creds := req.Authentication.(*ldap.SASLCredentials)
				switch string(creds.Credentials) {
				case "step1":
					sess.SetSASLState(creds.Mechanism, "nonce-1")
					_ = w.WriteResponse(&ldap.BindResponse{
						Code:            ldap.ResultSASLBindInProgress,
						ServerSASLCreds: []byte("challenge-1"),
					})
				case "step2":
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				case "step3":
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		resp1 := roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{
				Version:        3,
				Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step1")},
			},
		})
		if br, ok := resp1.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSASLBindInProgress {
			t.Fatalf("step1 response = %#v, want ResultSASLBindInProgress", resp1.Op)
		}

		resp2 := roundTrip(t, c, ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{
				Version:        3,
				Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step2")},
			},
		})
		if br, ok := resp2.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
			t.Fatalf("step2 response = %#v, want ResultSuccess", resp2.Op)
		}

		// A new bind with the same mechanism after completion must see cleared state.
		resp3 := roundTrip(t, c, ldap.Message{
			ID: 3,
			Op: &ldap.BindRequest{
				Version:        3,
				Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step3")},
			},
		})
		if br, ok := resp3.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
			t.Fatalf("step3 response = %#v, want ResultSuccess", resp3.Op)
		}

		if len(seenStates) != 3 || seenStates[0] != nil || seenStates[1] != "nonce-1" || seenStates[2] != nil {
			t.Fatalf("seenStates = %#v, want [nil, \"nonce-1\", nil]", seenStates)
		}
	})

	t.Run("ClearedOnStep2Failure", func(t *testing.T) {
		t.Parallel()

		var seenStates []any
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				req, ok := msg.Op.(*ldap.BindRequest)
				if !ok {
					return
				}
				sess := ldap.SessionFromContext(ctx)
				_, st := sess.SASLState()
				seenStates = append(seenStates, st)

				creds := req.Authentication.(*ldap.SASLCredentials)
				switch string(creds.Credentials) {
				case "step1":
					sess.SetSASLState(creds.Mechanism, "nonce-1")
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSASLBindInProgress})
				case "bad-step2":
					// Do not manually clear SASLState; ProtocolDefaults must clear it.
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultInvalidCredentials})
				case "retry":
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step1")}},
		})
		resp2 := roundTrip(t, c, ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("bad-step2")}},
		})
		if br, ok := resp2.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultInvalidCredentials {
			t.Fatalf("step2 response = %#v, want ResultInvalidCredentials", resp2.Op)
		}
		roundTrip(t, c, ldap.Message{
			ID: 3,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("retry")}},
		})

		if len(seenStates) != 3 || seenStates[0] != nil || seenStates[1] != "nonce-1" || seenStates[2] != nil {
			t.Fatalf("seenStates = %#v, want [nil, \"nonce-1\", nil]", seenStates)
		}
	})

	t.Run("ClearedWhenHandlerWritesNoResponse", func(t *testing.T) {
		t.Parallel()

		seenAfterNoResp := make(chan any, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				req, ok := msg.Op.(*ldap.BindRequest)
				if !ok {
					return
				}
				sess := ldap.SessionFromContext(ctx)
				creds := req.Authentication.(*ldap.SASLCredentials)
				switch string(creds.Credentials) {
				case "silent":
					sess.SetSASLState(creds.Mechanism, "stale")
					// Intentionally write no response.
				case "check":
					_, st := sess.SASLState()
					seenAfterNoResp <- st
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		mustWrite(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("silent")}},
		})
		roundTrip(t, c, ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("check")}},
		})
		if st := <-seenAfterNoResp; st != nil {
			t.Fatalf("SASLState after silent bind = %v, want nil", st)
		}
	})

	t.Run("EmptyMechanismAbortsAndReturnsAuthMethodNotSupported", func(t *testing.T) {
		t.Parallel()

		var emptyReached atomic.Bool
		seenAfterAbort := make(chan any, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				req, ok := msg.Op.(*ldap.BindRequest)
				if !ok {
					return
				}
				sess := ldap.SessionFromContext(ctx)
				creds := req.Authentication.(*ldap.SASLCredentials)
				if creds.Mechanism == "" {
					emptyReached.Store(true)
					return
				}
				switch string(creds.Credentials) {
				case "step1":
					sess.SetSASLState(creds.Mechanism, "nonce-1")
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSASLBindInProgress})
				case "check":
					_, st := sess.SASLState()
					seenAfterAbort <- st
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step1")}},
		})
		abortResp := roundTrip(t, c, ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: ""}},
		})
		if br, ok := abortResp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultAuthMethodNotSupported {
			t.Fatalf("empty mechanism response = %#v, want ResultAuthMethodNotSupported", abortResp.Op)
		}
		if emptyReached.Load() {
			t.Fatal("empty mechanism BindRequest reached inner handler")
		}

		roundTrip(t, c, ldap.Message{
			ID: 3,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("check")}},
		})
		if st := <-seenAfterAbort; st != nil {
			t.Fatalf("SASLState after empty mechanism abort = %v, want nil", st)
		}
	})

	t.Run("ClearedOnInterruptingOperation", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			interrupt  ldap.ProtocolOp
			rawWire    []byte // raw wire bytes for ID 2 when not encodable via WriteMessage
			noResponse bool
		}{
			"DifferentMechanism": {
				interrupt: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "OTHER"}},
			},
			"MechanismCaseMismatch": {
				interrupt: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "test"}},
			},
			"SimpleBind": {
				interrupt: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			},
			"WrongVersion": {
				interrupt: &ldap.BindRequest{Version: 2, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
			},
			"UnknownAuthMethod": { // BindRequest v3, ID 2, unknown authentication [7]
				rawWire: []byte{0x30, 0x0c, 0x02, 0x01, 0x02, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x87, 0x00},
			},
			"SearchRequest": {
				interrupt: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "objectClass"}},
			},
			"ExtendedRequest": {
				interrupt: &ldap.ExtendedRequest{Name: "1.2.3.4"},
			},
			"AbandonRequest": {
				interrupt:  &ldap.AbandonRequest{MessageID: 99},
				noResponse: true,
			},
		}

		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				stateAfterInterrupt := make(chan any, 1)
				srv := &ldap.Server{
					Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
						sess := ldap.SessionFromContext(ctx)
						switch op := msg.Op.(type) {
						case *ldap.BindRequest:
							if creds, ok := op.Authentication.(*ldap.SASLCredentials); ok && string(creds.Credentials) == "step1" {
								sess.SetSASLState("TEST", "nonce-1")
								_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSASLBindInProgress})
								return
							}
							if creds, ok := op.Authentication.(*ldap.SASLCredentials); ok && string(creds.Credentials) == "check" {
								_, st := sess.SASLState()
								stateAfterInterrupt <- st
								_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
								return
							}
							_, st := sess.SASLState()
							if st != nil {
								t.Errorf("interrupting BindRequest saw non-nil SASLState %v", st)
							}
							_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
						case *ldap.SearchRequest:
							_, st := sess.SASLState()
							if st != nil {
								t.Errorf("SearchRequest saw non-nil SASLState %v", st)
							}
							_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
						case *ldap.ExtendedRequest:
							_, st := sess.SASLState()
							if st != nil {
								t.Errorf("ExtendedRequest saw non-nil SASLState %v", st)
							}
							_ = w.WriteResponse(&ldap.ExtendedResponse{Code: ldap.ResultSuccess})
						case *ldap.AbandonRequest:
							_, st := sess.SASLState()
							if st != nil {
								t.Errorf("AbandonRequest saw non-nil SASLState %v", st)
							}
						}
					}),
				}
				c := dialServer(t, startServer(t, srv))

				roundTrip(t, c, ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("step1")}},
				})

				switch {
				case tc.rawWire != nil:
					if _, err := c.NetConn().Write(tc.rawWire); err != nil {
						t.Fatalf("Write() error = %v", err)
					}
					mustRead(t, c)
				case tc.noResponse:
					mustWrite(t, c, ldap.Message{ID: 2, Op: tc.interrupt})
				default:
					roundTrip(t, c, ldap.Message{ID: 2, Op: tc.interrupt})
				}

				roundTrip(t, c, ldap.Message{
					ID: 3,
					Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST", Credentials: []byte("check")}},
				})
				if st := <-stateAfterInterrupt; st != nil {
					t.Fatalf("SASLState after %s = %v, want nil", name, st)
				}
			})
		}
	})

	t.Run("ClearedOnUnbind", func(t *testing.T) {
		t.Parallel()

		unbindState := make(chan any, 1)
		srv := &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch msg.Op.(type) {
				case *ldap.BindRequest:
					sess.SetSASLState("TEST", "nonce-1")
					_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSASLBindInProgress})
				case *ldap.UnbindRequest:
					_, st := sess.SASLState()
					unbindState <- st
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))
		roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
		})
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.UnbindRequest{}})
		if st := <-unbindState; st != nil {
			t.Fatalf("SASLState during Unbind = %v, want nil", st)
		}
	})
}
