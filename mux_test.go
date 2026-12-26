package ldap_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

type recordedResponse struct {
	resp     ldap.Response
	controls []ldap.Control
}

type fakeResponseWriter struct {
	mu      sync.Mutex
	written []recordedResponse
	err     error
}

func (f *fakeResponseWriter) WriteResponse(resp ldap.Response, controls ...ldap.Control) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.written = append(f.written, recordedResponse{resp: resp, controls: controls})
	return nil
}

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

func TestServeMux_UnregisteredDefaults(t *testing.T) {
	t.Parallel()

	var mux ldap.ServeMux

	tests := map[string]struct {
		op   ldap.Operation
		want ldap.Response
	}{
		"Bind":     {&ldap.BindRequest{Version: 3}, &ldap.BindResponse{Code: ldap.ResultUnwillingToPerform}},
		"Search":   {&ldap.SearchRequest{}, &ldap.SearchResultDone{Code: ldap.ResultUnwillingToPerform}},
		"Modify":   {&ldap.ModifyRequest{}, &ldap.ModifyResponse{Code: ldap.ResultUnwillingToPerform}},
		"Add":      {&ldap.AddRequest{}, &ldap.AddResponse{Code: ldap.ResultUnwillingToPerform}},
		"Del":      {&ldap.DelRequest{}, &ldap.DelResponse{Code: ldap.ResultUnwillingToPerform}},
		"ModifyDN": {&ldap.ModifyDNRequest{}, &ldap.ModifyDNResponse{Code: ldap.ResultUnwillingToPerform}},
		"Compare":  {&ldap.CompareRequest{}, &ldap.CompareResponse{Code: ldap.ResultUnwillingToPerform}},
		"Extended": {&ldap.ExtendedRequest{Name: "1.2.3.4"}, &ldap.ExtendedResponse{Code: ldap.ResultProtocolError}},
		"Unbind":   {&ldap.UnbindRequest{}, nil},
		"Abandon":  {&ldap.AbandonRequest{MessageID: 1}, nil},
		"Nil":      {nil, nil},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: tc.op})
			if tc.want == nil {
				if len(w.written) != 0 {
					t.Fatalf("wrote %d responses for %T, want 0", len(w.written), tc.op)
				}
				return
			}
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].resp, tc.want) {
				t.Fatalf("written = %#v, want [%#v]", w.written, tc.want)
			}
		})
	}
}

func TestServeMux_Operations(t *testing.T) {
	t.Parallel()

	const oidTest ldap.OID = "1.3.6.1.4.1.99999.1"
	const oidNilResp ldap.OID = "1.3.6.1.4.1.99999.2"

	var (
		mux         ldap.ServeMux
		unbindSeen  = make(chan struct{}, 1)
		abandonSeen = make(chan ldap.MessageID, 1)
	)

	mux.HandleBind(func(_ context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
		if req.Name == "cn=sasl" {
			return &ldap.BindResponse{
				Code:            ldap.ResultSASLBindInProgress,
				ServerSASLCreds: []byte("challenge"),
			}, nil
		}
		return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
	})
	mux.HandleModify(func(_ context.Context, req *ldap.ModifyRequest) error {
		if req.Object != "cn=mod" {
			return &ldap.Error{Code: ldap.ResultNoSuchObject}
		}
		return nil
	})
	mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error { return nil })
	mux.HandleDel(func(_ context.Context, _ *ldap.DelRequest) error { return nil })
	mux.HandleModifyDN(func(_ context.Context, _ *ldap.ModifyDNRequest) error { return nil })
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		return string(req.AVA.Value) == "yes", nil
	})
	mux.HandleExtended(oidTest, func(_ context.Context, req *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return &ldap.ExtendedResponse{
			Code:  ldap.ResultSuccess,
			Name:  req.Name,
			Value: append([]byte("echo:"), req.Value...),
		}, nil
	})
	mux.HandleExtended(oidNilResp, func(_ context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
	})
	mux.HandleUnbind(func(_ context.Context, _ *ldap.UnbindRequest) {
		unbindSeen <- struct{}{}
	})
	mux.HandleAbandon(func(_ context.Context, req *ldap.AbandonRequest) {
		abandonSeen <- req.MessageID
	})

	c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux}))

	// Bind returning (nil, nil) -> ResultSuccess.
	resp := roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Name: "cn=simple", Authentication: &ldap.SimpleAuth{}},
	})
	if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
		t.Fatalf("Bind simple = %#v, want ResultSuccess", resp.Op)
	}

	// Bind returning custom BindResponse -> preserved as-is.
	resp = roundTrip(t, c, ldap.Message{
		ID: 2,
		Op: &ldap.BindRequest{Version: 3, Name: "cn=sasl", Authentication: &ldap.SASLCredentials{Mechanism: "PLAIN"}},
	})
	if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSASLBindInProgress || string(br.ServerSASLCreds) != "challenge" {
		t.Fatalf("Bind sasl = %#v, want SASLBindInProgress with challenge", resp.Op)
	}

	// Modify, Add, Del, ModifyDN.
	resp = roundTrip(t, c, ldap.Message{ID: 3, Op: &ldap.ModifyRequest{Object: "cn=mod"}})
	if mr, ok := resp.Op.(*ldap.ModifyResponse); !ok || mr.Code != ldap.ResultSuccess {
		t.Fatalf("Modify = %#v, want ResultSuccess", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{ID: 4, Op: &ldap.AddRequest{Entry: "cn=add"}})
	if ar, ok := resp.Op.(*ldap.AddResponse); !ok || ar.Code != ldap.ResultSuccess {
		t.Fatalf("Add = %#v, want ResultSuccess", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{ID: 5, Op: &ldap.DelRequest{Entry: "cn=del"}})
	if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
		t.Fatalf("Del = %#v, want ResultSuccess", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{ID: 6, Op: &ldap.ModifyDNRequest{Entry: "cn=old", NewRDN: "cn=new"}})
	if mdr, ok := resp.Op.(*ldap.ModifyDNResponse); !ok || mdr.Code != ldap.ResultSuccess {
		t.Fatalf("ModifyDN = %#v, want ResultSuccess", resp.Op)
	}

	// Compare true and false.
	resp = roundTrip(t, c, ldap.Message{
		ID: 7,
		Op: &ldap.CompareRequest{Entry: "cn=x", AVA: ldap.AttributeValueAssertion{Attribute: "a", Value: []byte("yes")}},
	})
	if cr, ok := resp.Op.(*ldap.CompareResponse); !ok || cr.Code != ldap.ResultCompareTrue {
		t.Fatalf("Compare(true) = %#v, want ResultCompareTrue", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{
		ID: 8,
		Op: &ldap.CompareRequest{Entry: "cn=x", AVA: ldap.AttributeValueAssertion{Attribute: "a", Value: []byte("no")}},
	})
	if cr, ok := resp.Op.(*ldap.CompareResponse); !ok || cr.Code != ldap.ResultCompareFalse {
		t.Fatalf("Compare(false) = %#v, want ResultCompareFalse", resp.Op)
	}

	// Extended: registered with value, registered returning (nil, nil), unregistered.
	resp = roundTrip(t, c, ldap.Message{ID: 9, Op: &ldap.ExtendedRequest{Name: oidTest, Value: []byte("hi")}})
	if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess || er.Name != oidTest || string(er.Value) != "echo:hi" {
		t.Fatalf("Extended(oidTest) = %#v, want echo:hi", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{ID: 10, Op: &ldap.ExtendedRequest{Name: oidNilResp}})
	if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess {
		t.Fatalf("Extended(oidNilResp) = %#v, want ResultSuccess", resp.Op)
	}
	resp = roundTrip(t, c, ldap.Message{ID: 11, Op: &ldap.ExtendedRequest{Name: "1.3.6.1.4.1.99999.99"}})
	if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultProtocolError {
		t.Fatalf("Extended(unknown) = %#v, want ResultProtocolError", resp.Op)
	}

	// Abandon and Unbind.
	mustWrite(t, c, ldap.Message{ID: 12, Op: &ldap.AbandonRequest{MessageID: 99}})
	if got := <-abandonSeen; got != 99 {
		t.Fatalf("Abandon saw %d, want 99", got)
	}
	mustWrite(t, c, ldap.Message{ID: 13, Op: &ldap.UnbindRequest{}})
	<-unbindSeen
}

func TestServeMux_Search(t *testing.T) {
	t.Parallel()

	entryCtrl := ldap.Control{Type: "1.2.3.4", Value: []byte("e")}
	refCtrl := ldap.Control{Type: "1.2.3.5", Value: []byte("r")}
	doneCtrl := ldap.Control{Type: "1.2.3.6", Value: []byte("d")}

	var mux ldap.ServeMux
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, req *ldap.SearchRequest) error {
		if _, ok := ctx.(ldap.SearchWriter); ok {
			t.Error("ctx unexpectedly implements SearchWriter")
		}
		if err := w.WriteEntry(nil); err == nil {
			t.Error("WriteEntry(nil) error = nil, want non-nil")
		}
		if err := w.WriteReference(nil); err == nil {
			t.Error("WriteReference(nil) error = nil, want non-nil")
		}
		if err := w.WriteEntry(&ldap.SearchResultEntry{
			ObjectName: "cn=alice,dc=example,dc=com",
			Attributes: []ldap.PartialAttribute{{Type: "cn", Values: [][]byte{[]byte("alice")}}},
		}, entryCtrl); err != nil {
			return err
		}
		if err := w.WriteReference(&ldap.SearchResultReference{
			URIs: []ldap.URI{"ldap://ref.example.com"},
		}, refCtrl); err != nil {
			return err
		}
		ldap.AddResponseControl(ctx, doneCtrl)
		if req.SizeLimit == 1 {
			return &ldap.Error{Code: ldap.ResultSizeLimitExceeded}
		}
		return nil
	})

	ln := startServer(t, &ldap.Server{Handler: &mux})

	for _, tc := range []struct {
		name      string
		sizeLimit uint32
		wantCode  ldap.ResultCode
	}{
		{"Success", 0, ldap.ResultSuccess},
		{"SizeLimitError", 1, ldap.ResultSizeLimitExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := dialServer(t, ln)
			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject: "dc=example,dc=com",
					SizeLimit:  tc.sizeLimit,
					Filter:     &filter.Present{Attribute: "cn"},
				},
			})

			msg1 := mustRead(t, c)
			entry, ok := msg1.Op.(*ldap.SearchResultEntry)
			if !ok || entry.ObjectName != "cn=alice,dc=example,dc=com" || !reflect.DeepEqual(msg1.Controls, []ldap.Control{entryCtrl}) {
				t.Fatalf("msg1 = %#v, want entry with entryCtrl", msg1)
			}

			msg2 := mustRead(t, c)
			ref, ok := msg2.Op.(*ldap.SearchResultReference)
			if !ok || !reflect.DeepEqual(ref.URIs, []ldap.URI{"ldap://ref.example.com"}) || !reflect.DeepEqual(msg2.Controls, []ldap.Control{refCtrl}) {
				t.Fatalf("msg2 = %#v, want reference with refCtrl", msg2)
			}

			msg3 := mustRead(t, c)
			done, ok := msg3.Op.(*ldap.SearchResultDone)
			if !ok || done.Code != tc.wantCode || !reflect.DeepEqual(msg3.Controls, []ldap.Control{doneCtrl}) {
				t.Fatalf("msg3 = %#v, want SearchResultDone(%v) with doneCtrl", msg3, tc.wantCode)
			}
		})
	}
}

func TestServeMux_Errors(t *testing.T) {
	t.Parallel()

	t.Run("LDAPErrorPreserved", func(t *testing.T) {
		t.Parallel()

		want := ldap.Result{
			Code:              ldap.ResultNoSuchObject,
			MatchedDN:         "dc=example,dc=com",
			DiagnosticMessage: "entry not found",
			Referral:          []ldap.URI{"ldap://ref.example.com"},
		}
		var mux ldap.ServeMux
		mux.HandleDel(func(_ context.Context, _ *ldap.DelRequest) error {
			return &ldap.Error{Result: want}
		})

		c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux}))
		resp := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=missing,dc=example,dc=com"}})
		dr, ok := resp.Op.(*ldap.DelResponse)
		if !ok || !reflect.DeepEqual(dr.Result, want) {
			t.Fatalf("DelResponse = %#v, want %#v", resp.Op, want)
		}
	})

	t.Run("InternalErrorLoggedAndMasked", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		var mux ldap.ServeMux
		mux.HandleAdd(func(ctx context.Context, _ *ldap.AddRequest) error {
			ldap.AddResponseControl(ctx, ldap.Control{Type: "1.2.3.4", Value: []byte("stale")})
			return errors.New("secret database credentials")
		})

		srv := &ldap.Server{
			Handler:  &mux,
			ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
		}
		c := dialServer(t, startServer(t, srv))
		resp := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.AddRequest{Entry: "cn=x"}})
		ar, ok := resp.Op.(*ldap.AddResponse)
		if !ok || ar.Code != ldap.ResultOther || ar.DiagnosticMessage != "internal error" {
			t.Fatalf("AddResponse = %#v, want ResultOther(internal error)", resp.Op)
		}
		if len(resp.Controls) != 0 {
			t.Fatalf("AddResponse controls = %#v, want none on internal error", resp.Controls)
		}
		if !bytes.Contains(logBuf.Bytes(), []byte("secret database credentials")) {
			t.Fatalf("ErrorLog = %q, want underlying error logged", logBuf.String())
		}
	})

	t.Run("AbandonedAndClosedNotLogged", func(t *testing.T) {
		t.Parallel()

		for name, retErr := range map[string]error{
			"Abandoned": ldap.ErrRequestAbandoned,
			"Closed":    ldap.ErrSessionClosed,
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var mux ldap.ServeMux
				mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error {
					return retErr
				})

				w := &fakeResponseWriter{}
				mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: &ldap.AddRequest{Entry: "cn=x"}})
				if len(w.written) != 0 {
					t.Fatalf("wrote %d responses for %v, want 0", len(w.written), retErr)
				}
			})
		}

		t.Run("AbandonedCtxErr", func(t *testing.T) {
			t.Parallel()

			var logBuf bytes.Buffer
			started := make(chan struct{})
			returned := make(chan struct{})

			var mux ldap.ServeMux
			mux.HandleSearch(func(ctx context.Context, _ ldap.SearchWriter, _ *ldap.SearchRequest) error {
				close(started)
				<-ctx.Done()
				defer close(returned)
				return ctx.Err()
			})

			srv := &ldap.Server{
				Handler:  &mux,
				ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})
			<-returned

			// Close the client so the session exits and Shutdown waits for the
			// abandoned handler goroutine to finish writeResult.
			_ = c.Close()
			if err := srv.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			if logBuf.Len() != 0 {
				t.Fatalf("ErrorLog = %q, want empty after abandoned Search returned ctx.Err()", logBuf.String())
			}
		})
	})

	t.Run("EncodeErrorLoggedAndFallbackSent", func(t *testing.T) {
		t.Parallel()

		var logBuf bytes.Buffer
		var mux ldap.ServeMux
		// Non-nil empty Referral violates SIZE (1..MAX) during BER encoding.
		invalidRes := ldap.Result{Code: ldap.ResultReferral, Referral: []ldap.URI{}}
		mux.HandleBind(func(_ context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
			return &ldap.BindResponse{Result: invalidRes}, nil
		})
		mux.HandleDel(func(_ context.Context, _ *ldap.DelRequest) error {
			return &ldap.Error{Result: invalidRes}
		})

		srv := &ldap.Server{
			Handler:  &mux,
			ErrorLog: slog.New(slog.NewTextHandler(&logBuf, nil)),
		}
		c := dialServer(t, startServer(t, srv))

		resp := roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		})
		if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultOther || br.DiagnosticMessage != "internal error" {
			t.Fatalf("BindResponse = %#v, want ResultOther(internal error)", resp.Op)
		}

		resp = roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
		if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultOther || dr.DiagnosticMessage != "internal error" {
			t.Fatalf("DelResponse = %#v, want ResultOther(internal error)", resp.Op)
		}

		if !bytes.Contains(logBuf.Bytes(), []byte("failed to encode response")) {
			t.Fatalf("ErrorLog = %q, want encode failure logged", logBuf.String())
		}
	})
}

func TestServeMux_ControlsAndIntermediate(t *testing.T) {
	t.Parallel()

	const oidExt ldap.OID = "1.3.6.1.4.1.99999.10"
	reqCtrl := ldap.Control{Type: "1.2.3.1", Criticality: true, Value: []byte("in")}
	interCtrl := ldap.Control{Type: "1.2.3.2", Value: []byte("mid")}
	respCtrl1 := ldap.Control{Type: "1.2.3.3", Value: []byte("out1")}
	respCtrl2 := ldap.Control{Type: "1.2.3.4", Value: []byte("out2")}

	t.Run("OutsideMuxContext", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()
		if got := ldap.RequestControls(ctx); got != nil {
			t.Fatalf("RequestControls(plain) = %v, want nil", got)
		}
		// Must not panic outside a ServeMux context.
		ldap.AddResponseControl(ctx, respCtrl1)
		if err := ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{Name: oidExt}); err == nil {
			t.Fatal("WriteIntermediate(plain) error = nil, want non-nil")
		}
	})

	t.Run("RequestControlsAndIntermediateAndErrorControls", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			name     string
			val      string
			wantCode ldap.ResultCode
		}{
			{"Success", "ok", ldap.ResultSuccess},
			{"Error", "fail", ldap.ResultInvalidCredentials},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				var gotReqCtrls []ldap.Control
				var mux ldap.ServeMux
				mux.HandleExtended(oidExt, func(ctx context.Context, req *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
					gotReqCtrls = ldap.RequestControls(ctx)

					if err := ldap.WriteIntermediate(ctx, nil); err == nil {
						t.Error("WriteIntermediate(nil) error = nil, want non-nil")
					}
					if err := ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{
						Name:  oidExt,
						Value: []byte("progress"),
					}, interCtrl); err != nil {
						return nil, err
					}

					ldap.AddResponseControl(ctx, respCtrl1)
					ldap.AddResponseControl(ctx, respCtrl2)

					if string(req.Value) == "fail" {
						return nil, &ldap.Error{Code: ldap.ResultInvalidCredentials}
					}
					return &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: oidExt}, nil
				})

				c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux}))

				mustWrite(t, c, ldap.Message{
					ID:       1,
					Op:       &ldap.ExtendedRequest{Name: oidExt, Value: []byte(tc.val)},
					Controls: []ldap.Control{reqCtrl},
				})

				inter := mustRead(t, c)
				ir, ok := inter.Op.(*ldap.IntermediateResponse)
				if !ok || ir.Name != oidExt || string(ir.Value) != "progress" || !reflect.DeepEqual(inter.Controls, []ldap.Control{interCtrl}) {
					t.Fatalf("intermediate = %#v, want progress with interCtrl", inter)
				}

				final := mustRead(t, c)
				er, ok := final.Op.(*ldap.ExtendedResponse)
				if !ok || er.Code != tc.wantCode || !reflect.DeepEqual(final.Controls, []ldap.Control{respCtrl1, respCtrl2}) {
					t.Fatalf("final = %#v, want code %v with respCtrl1+respCtrl2", final, tc.wantCode)
				}

				if !reflect.DeepEqual(gotReqCtrls, []ldap.Control{reqCtrl}) {
					t.Fatalf("RequestControls = %#v, want [%#v]", gotReqCtrls, reqCtrl)
				}
			})
		}
	})

	t.Run("NoResponseOpsRejectIntermediate", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		var gotCtrls []ldap.Control
		var interErr error
		mux.HandleAbandon(func(ctx context.Context, _ *ldap.AbandonRequest) {
			gotCtrls = ldap.RequestControls(ctx)
			interErr = ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{Name: oidExt})
		})

		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.AbandonRequest{MessageID: 5},
			Controls: []ldap.Control{reqCtrl},
		})
		if !reflect.DeepEqual(gotCtrls, []ldap.Control{reqCtrl}) {
			t.Fatalf("RequestControls in Abandon = %#v, want [%#v]", gotCtrls, reqCtrl)
		}
		if interErr == nil {
			t.Fatal("WriteIntermediate in Abandon error = nil, want non-nil")
		}
		if len(w.written) != 0 {
			t.Fatalf("Abandon wrote %d responses, want 0", len(w.written))
		}
	})
}

func TestServeMux_PanicsOnInvalidRegistration(t *testing.T) {
	t.Parallel()

	var mux ldap.ServeMux
	assertPanics(t, func() { mux.HandleBind(nil) })
	assertPanics(t, func() { mux.HandleSearch(nil) })
	assertPanics(t, func() { mux.HandleModify(nil) })
	assertPanics(t, func() { mux.HandleAdd(nil) })
	assertPanics(t, func() { mux.HandleDel(nil) })
	assertPanics(t, func() { mux.HandleModifyDN(nil) })
	assertPanics(t, func() { mux.HandleCompare(nil) })
	assertPanics(t, func() { mux.HandleExtended("1.2.3", nil) })
	assertPanics(t, func() {
		mux.HandleExtended("", func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
			return nil, nil //nolint:nilnil // Dummy handler; registration panics before it can run.
		})
	})
	assertPanics(t, func() {
		mux.HandleExtended("not.an.oid", func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
			return nil, nil //nolint:nilnil // Dummy handler; registration panics before it can run.
		})
	})
	assertPanics(t, func() { mux.HandleUnbind(nil) })
	assertPanics(t, func() { mux.HandleAbandon(nil) })
}

func TestServeMux_ConcurrentAccess(t *testing.T) {
	t.Parallel()

	var mux ldap.ServeMux
	mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error { return nil })

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				w := &fakeResponseWriter{}
				mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: &ldap.AddRequest{Entry: "cn=x"}})
			}
		})
	}
	wg.Go(func() {
		for range 50 {
			mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error { return nil })
			mux.HandleExtended("1.2.3.4", func(_ context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
				return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
			})
		}
	})
	wg.Wait()
}
