package ldap_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestServeMux_UnregisteredDefaults(t *testing.T) {
	t.Parallel()

	var mux ldap.ServeMux

	tests := map[string]struct {
		op   ldap.ProtocolOp
		want ldap.ResponseOp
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
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].Op, tc.want) {
				t.Fatalf("written = %#v, want [%#v]", w.written, tc.want)
			}
		})
	}
}

func TestServeMux_Operations(t *testing.T) {
	t.Parallel()

	const (
		oidEcho    ldap.OID = "1.3.6.1.4.1.99999.1"
		oidNilResp ldap.OID = "1.3.6.1.4.1.99999.2"
		oidErr     ldap.OID = "1.3.6.1.4.1.99999.3"
	)
	result := ldap.Result{
		Code:              ldap.ResultNoSuchObject,
		MatchedDN:         "dc=example,dc=com",
		DiagnosticMessage: "entry not found",
		Referral:          []ldap.URI{"ldap://ref.example.com"},
	}

	var mux ldap.ServeMux
	mux.HandleBind(func(_ context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
		switch req.Name {
		case "cn=sasl":
			return &ldap.BindResponse{Code: ldap.ResultSASLBindInProgress, ServerSASLCreds: []byte("challenge")}, nil
		case "cn=bad":
			return nil, &ldap.Error{Result: result}
		default:
			return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
		}
	})
	mux.HandleModify(func(context.Context, *ldap.ModifyRequest) error { return &ldap.Error{Result: result} })
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		if req.Entry == "cn=bad" {
			return false, &ldap.Error{Result: result}
		}
		return false, nil
	})
	mux.HandleExtended(oidEcho, func(_ context.Context, req *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return &ldap.ExtendedResponse{Name: req.Name, Value: req.Value}, nil
	})
	mux.HandleExtended(oidNilResp, func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
	})
	mux.HandleExtended(oidErr, func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, &ldap.Error{Result: result}
	})

	// TestServeMux_CriticalControls tests the success responses.
	tests := map[string]struct {
		op   ldap.RequestOp
		want ldap.ResponseOp
	}{
		"BindNil":        {&ldap.BindRequest{}, &ldap.BindResponse{}},
		"BindCustom":     {&ldap.BindRequest{Name: "cn=sasl"}, &ldap.BindResponse{Code: ldap.ResultSASLBindInProgress, ServerSASLCreds: []byte("challenge")}},
		"BindError":      {&ldap.BindRequest{Name: "cn=bad"}, &ldap.BindResponse{Result: result}},
		"ModifyError":    {&ldap.ModifyRequest{}, &ldap.ModifyResponse{Result: result}},
		"CompareFalse":   {&ldap.CompareRequest{}, &ldap.CompareResponse{Code: ldap.ResultCompareFalse}},
		"CompareError":   {&ldap.CompareRequest{Entry: "cn=bad"}, &ldap.CompareResponse{Result: result}},
		"ExtendedCustom": {&ldap.ExtendedRequest{Name: oidEcho, Value: []byte("hi")}, &ldap.ExtendedResponse{Name: oidEcho, Value: []byte("hi")}},
		"ExtendedNil":    {&ldap.ExtendedRequest{Name: oidNilResp}, &ldap.ExtendedResponse{}},
		"ExtendedError":  {&ldap.ExtendedRequest{Name: oidErr}, &ldap.ExtendedResponse{Result: result}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: tc.op})
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].Op, tc.want) {
				t.Errorf("responses = %#v, want [%#v]", w.written, tc.want)
			}
		})
	}
}

func TestServeMux_Search(t *testing.T) {
	t.Parallel()

	want := []ldap.Message{
		{Op: &ldap.SearchResultEntry{ObjectName: "cn=alice"}, Controls: []ldap.Control{{Type: "1.2.3.4"}}},
		{Op: &ldap.SearchResultReference{URIs: []ldap.URI{"ldap://ref.example.com"}}, Controls: []ldap.Control{{Type: "1.2.3.5"}}},
		{Op: &ldap.SearchResultDone{Code: ldap.ResultSizeLimitExceeded}, Controls: []ldap.Control{{Type: "1.2.3.6"}}},
	}

	var mux ldap.ServeMux
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
		if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=alice"}, ldap.Control{Type: "1.2.3.4"}); err != nil {
			return err
		}
		if err := w.WriteReference(&ldap.SearchResultReference{URIs: []ldap.URI{"ldap://ref.example.com"}}, ldap.Control{Type: "1.2.3.5"}); err != nil {
			return err
		}
		ldap.AddResponseControl(ctx, ldap.Control{Type: "1.2.3.6"})
		return &ldap.Error{Code: ldap.ResultSizeLimitExceeded}
	})

	w := &fakeResponseWriter{}
	mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: &ldap.SearchRequest{}})
	if !reflect.DeepEqual(w.written, want) {
		t.Errorf("responses = %#v, want %#v", w.written, want)
	}
}

func TestServeMux_Errors(t *testing.T) {
	t.Parallel()

	t.Run("InternalErrorLoggedAndMasked", func(t *testing.T) {
		t.Parallel()

		const secret = "secret database credentials"
		logger, logBuf := newTestLogger()
		var mux ldap.ServeMux
		mux.HandleAdd(func(ctx context.Context, _ *ldap.AddRequest) error {
			ldap.AddResponseControl(ctx, ldap.Control{Type: "1.2.3.4", Value: []byte("stale")})
			return errors.New(secret)
		})

		srv := &ldap.Server{
			Handler:  &mux,
			ErrorLog: logger,
		}
		c := dialServer(t, startServer(t, srv))
		resp := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.AddRequest{Entry: "cn=x"}})
		ar, ok := resp.Op.(*ldap.AddResponse)
		if !ok || ar.Code != ldap.ResultOther || ar.DiagnosticMessage == "" || strings.Contains(ar.DiagnosticMessage, secret) {
			t.Fatalf("AddResponse = %#v, want ResultOther with generic diagnostic message", resp.Op)
		}
		if len(resp.Controls) != 0 {
			t.Fatalf("AddResponse controls = %#v, want none on internal error", resp.Controls)
		}
		if !strings.Contains(logBuf.String(), secret) {
			t.Fatalf("ErrorLog = %q, want underlying error logged", logBuf.String())
		}
	})

	t.Run("AbandonedAndClosedIgnored", func(t *testing.T) {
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

			logger, logBuf := newTestLogger()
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
				ErrorLog: logger,
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})
			<-returned

			_ = c.Close()
			if err := srv.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown() error = %v", err)
			}
			if logBuf.Len() != 0 {
				t.Fatalf("ErrorLog = %q, want empty after abandoned Search returned ctx.Err()", logBuf.String())
			}
		})
	})

	t.Run("Canceled", func(t *testing.T) {
		t.Parallel()

		t.Run("DirectErrRequestCanceled", func(t *testing.T) {
			t.Parallel()

			var mux ldap.ServeMux
			mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error {
				return ldap.ErrRequestCanceled
			})

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: &ldap.AddRequest{Entry: "cn=x"}})
			want := []ldap.Message{{Op: &ldap.AddResponse{Code: ldap.ResultCanceled}}}
			if !reflect.DeepEqual(w.written, want) {
				t.Fatalf("responses = %#v, want %#v", w.written, want)
			}
		})

		t.Run("CanceledCtxErr", func(t *testing.T) {
			t.Parallel()

			logger, logBuf := newTestLogger()
			started := make(chan struct{})
			var mux ldap.ServeMux
			mux.HandleSearch(func(ctx context.Context, _ ldap.SearchWriter, _ *ldap.SearchRequest) error {
				close(started)
				<-ctx.Done()
				return ctx.Err()
			})
			mux.HandleExtended(ldap.OIDCancel, func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
				return nil, ldap.SessionFromContext(ctx).Cancel(ctx, 1)
			})

			srv := &ldap.Server{Handler: &mux, ErrorLog: logger}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-started
			mustWrite(t, c, ldap.Message{
				ID: 2,
				Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel},
			})

			got := map[ldap.MessageID]ldap.ProtocolOp{}
			for range 2 {
				msg := mustRead(t, c)
				got[msg.ID] = msg.Op
			}
			if done, ok := got[1].(*ldap.SearchResultDone); !ok || done.Code != ldap.ResultCanceled {
				t.Errorf("msg 1 response = %#v, want SearchResultDone(canceled)", got[1])
			}
			if extResp, ok := got[2].(*ldap.ExtendedResponse); !ok || extResp.Code != ldap.ResultSuccess {
				t.Errorf("msg 2 response = %#v, want ExtendedResponse(success)", got[2])
			}
			if logBuf.Len() != 0 {
				t.Errorf("ErrorLog = %q, want empty", logBuf.String())
			}
		})

		t.Run("ExplicitErrorPreserved", func(t *testing.T) {
			t.Parallel()

			started := make(chan struct{})
			var mux ldap.ServeMux
			mux.HandleDel(func(ctx context.Context, _ *ldap.DelRequest) error {
				close(started)
				<-ctx.Done()
				return ldap.Errorf(ldap.ResultNoSuchObject, "gone")
			})
			mux.HandleExtended(ldap.OIDCancel, func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
				return nil, ldap.SessionFromContext(ctx).Cancel(ctx, 1)
			})

			c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux}))
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

			got := map[ldap.MessageID]ldap.ProtocolOp{}
			for range 2 {
				msg := mustRead(t, c)
				got[msg.ID] = msg.Op
			}
			if dr, ok := got[1].(*ldap.DelResponse); !ok || dr.Code != ldap.ResultNoSuchObject {
				t.Errorf("msg 1 response = %#v, want DelResponse(noSuchObject)", got[1])
			}
			if er, ok := got[2].(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultTooLate {
				t.Errorf("msg 2 response = %#v, want ExtendedResponse(tooLate)", got[2])
			}
		})

		t.Run("UnrelatedErrorNotSwallowed", func(t *testing.T) {
			t.Parallel()

			logger, logBuf := newTestLogger()
			started := make(chan struct{})
			var mux ldap.ServeMux
			mux.HandleDel(func(ctx context.Context, _ *ldap.DelRequest) error {
				close(started)
				<-ctx.Done()
				return errors.New("disk full")
			})
			mux.HandleExtended(ldap.OIDCancel, func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
				return nil, ldap.SessionFromContext(ctx).Cancel(ctx, 1)
			})

			c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux, ErrorLog: logger}))
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			<-started
			mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.ExtendedRequest{Name: ldap.OIDCancel}})

			got := map[ldap.MessageID]ldap.ProtocolOp{}
			for range 2 {
				msg := mustRead(t, c)
				got[msg.ID] = msg.Op
			}
			if dr, ok := got[1].(*ldap.DelResponse); !ok || dr.Code != ldap.ResultOther {
				t.Errorf("msg 1 response = %#v, want DelResponse(other)", got[1])
			}
			if er, ok := got[2].(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultTooLate {
				t.Errorf("msg 2 response = %#v, want ExtendedResponse(tooLate)", got[2])
			}
			if !strings.Contains(logBuf.String(), "disk full") {
				t.Errorf("ErrorLog = %q, want disk full logged", logBuf.String())
			}
		})
	})

	t.Run("EncodeErrorLoggedAndFallbackSent", func(t *testing.T) {
		t.Parallel()

		logger, logBuf := newTestLogger()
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
			ErrorLog: logger,
		}
		c := dialServer(t, startServer(t, srv))

		resp := roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		})
		if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultOther {
			t.Fatalf("BindResponse = %#v, want ResultOther", resp.Op)
		}

		resp = roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=x"}})
		if dr, ok := resp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultOther {
			t.Fatalf("DelResponse = %#v, want ResultOther", resp.Op)
		}

		if logBuf.Len() == 0 {
			t.Fatal("ErrorLog is empty, want encode failure logged")
		}
	})
}

func TestServeMux_ControlsAndIntermediate(t *testing.T) {
	t.Parallel()

	const oidExt ldap.OID = "1.3.6.1.4.1.99999.10"
	reqCtrl := ldap.Control{Type: "1.2.3.1", Critical: true, Value: []byte("in")}

	t.Run("OutsideMuxContext", func(t *testing.T) {
		t.Parallel()

		ctx := t.Context()
		if got := ldap.RequestControls(ctx); got != nil {
			t.Fatalf("RequestControls(plain) = %v, want nil", got)
		}
		// Must not panic outside a ServeMux context.
		ldap.AddResponseControl(ctx, ldap.Control{Type: "1.2.3.3"})
		if err := ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{Name: oidExt}); err == nil {
			t.Fatal("WriteIntermediate(plain) error = nil, want non-nil")
		}
	})

	t.Run("NoRequestControlsReturnsNil", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		var got []ldap.Control
		mux.HandleDel(func(ctx context.Context, _ *ldap.DelRequest) error {
			got = ldap.RequestControls(ctx)
			return nil
		})

		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		if got != nil {
			t.Fatalf("RequestControls() = %#v, want nil", got)
		}
	})

	for _, code := range []ldap.ResultCode{ldap.ResultSuccess, ldap.ResultInvalidCredentials} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()

			inter := &ldap.IntermediateResponse{Name: oidExt, Value: []byte("progress")}
			interCtrl := ldap.Control{Type: "1.2.3.2"}
			respCtrl1 := ldap.Control{Type: "1.2.3.3"}
			respCtrl2 := ldap.Control{Type: "1.2.3.4"}

			var gotReqCtrls []ldap.Control
			var mux ldap.ServeMux
			mux.HandleExtended(oidExt, func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
				gotReqCtrls = ldap.RequestControls(ctx)
				if err := ldap.WriteIntermediate(ctx, nil); err == nil {
					t.Error("WriteIntermediate(nil) error = nil, want non-nil")
				}
				if err := ldap.WriteIntermediate(ctx, inter, interCtrl); err != nil {
					t.Errorf("WriteIntermediate() error = %v", err)
				}
				ldap.AddResponseControl(ctx, respCtrl1)
				ldap.AddResponseControl(ctx, respCtrl2)
				if code != ldap.ResultSuccess {
					return nil, &ldap.Error{Code: code}
				}
				return &ldap.ExtendedResponse{}, nil
			}, ldap.SupportedControls(reqCtrl.Type))

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID:       1,
				Op:       &ldap.ExtendedRequest{Name: oidExt},
				Controls: []ldap.Control{reqCtrl},
			})
			want := []ldap.Message{
				{Op: inter, Controls: []ldap.Control{interCtrl}},
				{Op: &ldap.ExtendedResponse{Code: code}, Controls: []ldap.Control{respCtrl1, respCtrl2}},
			}
			if !reflect.DeepEqual(w.written, want) {
				t.Errorf("responses = %#v, want %#v", w.written, want)
			}
			if !reflect.DeepEqual(gotReqCtrls, []ldap.Control{reqCtrl}) {
				t.Errorf("RequestControls() = %#v, want [%#v]", gotReqCtrls, reqCtrl)
			}
		})
	}

	noRespOps := map[string]ldap.RequestOp{
		"Abandon": &ldap.AbandonRequest{MessageID: 5},
		"Unbind":  &ldap.UnbindRequest{},
	}
	for name, op := range noRespOps {
		t.Run("NoResponseOpRejectsIntermediate/"+name, func(t *testing.T) {
			t.Parallel()

			var mux ldap.ServeMux
			var gotCtrls []ldap.Control
			var interErr error
			record := func(ctx context.Context) {
				gotCtrls = ldap.RequestControls(ctx)
				interErr = ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{Name: oidExt})
			}
			mux.HandleAbandon(func(ctx context.Context, _ *ldap.AbandonRequest) { record(ctx) }, ldap.SupportedControls(reqCtrl.Type))
			mux.HandleUnbind(func(ctx context.Context, _ *ldap.UnbindRequest) { record(ctx) })

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID:       1,
				Op:       op,
				Controls: []ldap.Control{reqCtrl},
			})
			if !reflect.DeepEqual(gotCtrls, []ldap.Control{reqCtrl}) {
				t.Fatalf("RequestControls = %#v, want [%#v]", gotCtrls, reqCtrl)
			}
			if interErr == nil {
				t.Fatal("WriteIntermediate error = nil, want non-nil")
			}
			if len(w.written) != 0 {
				t.Fatalf("wrote %d responses, want 0", len(w.written))
			}
		})
	}
}

func TestServeMux_CriticalControls(t *testing.T) {
	t.Parallel()

	const (
		oidExt    ldap.OID = "1.3.6.1.4.1.99999.20"
		oidCtrlA  ldap.OID = "1.3.6.1.4.1.99999.21"
		oidCtrlB  ldap.OID = "1.3.6.1.4.1.99999.22"
		oidCtrlNo ldap.OID = "1.3.6.1.4.1.99999.23"
	)

	optA := ldap.SupportedControls(oidCtrlA)
	optB := ldap.SupportedControls(oidCtrlB)

	var mux ldap.ServeMux
	mux.HandleBind(func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
		return &ldap.BindResponse{}, nil
	}, optA, optB)
	mux.HandleSearch(func(context.Context, ldap.SearchWriter, *ldap.SearchRequest) error { return nil }, optA, optB)
	mux.HandleModify(func(context.Context, *ldap.ModifyRequest) error { return nil }, optA, optB)
	mux.HandleAdd(func(context.Context, *ldap.AddRequest) error { return nil }, optA, optB)
	mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil }, optA, optB)
	mux.HandleModifyDN(func(context.Context, *ldap.ModifyDNRequest) error { return nil }, optA, optB)
	mux.HandleCompare(func(context.Context, *ldap.CompareRequest) (bool, error) { return true, nil }, optA, optB)
	mux.HandleExtended(oidExt, func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return &ldap.ExtendedResponse{}, nil
	}, optA, optB)

	ops := map[string]struct {
		op   ldap.RequestOp
		want ldap.ResponseOp // response to allowed controls
	}{
		"Bind":     {&ldap.BindRequest{Version: 3}, &ldap.BindResponse{}},
		"Search":   {&ldap.SearchRequest{}, &ldap.SearchResultDone{}},
		"Modify":   {&ldap.ModifyRequest{}, &ldap.ModifyResponse{}},
		"Add":      {&ldap.AddRequest{}, &ldap.AddResponse{}},
		"Del":      {&ldap.DelRequest{}, &ldap.DelResponse{}},
		"ModifyDN": {&ldap.ModifyDNRequest{}, &ldap.ModifyDNResponse{}},
		"Compare":  {&ldap.CompareRequest{}, &ldap.CompareResponse{Code: ldap.ResultCompareTrue}},
		"Extended": {&ldap.ExtendedRequest{Name: oidExt}, &ldap.ExtendedResponse{}},
	}
	for name, tc := range ops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID:       1,
				Op:       tc.op,
				Controls: []ldap.Control{{Type: oidCtrlA, Critical: true}, {Type: oidCtrlB, Critical: true}, {Type: oidCtrlNo}},
			})
			if len(w.written) != 1 || !reflect.DeepEqual(w.written[0].Op, tc.want) {
				t.Errorf("responses to allowed controls = %#v, want [%#v]", w.written, tc.want)
			}

			w = &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID:       1,
				Op:       tc.op,
				Controls: []ldap.Control{{Type: oidCtrlNo, Critical: true}},
			})
			if len(w.written) != 1 {
				t.Fatalf("wrote %d responses to unsupported control, want 1", len(w.written))
			}
			code := reflect.ValueOf(w.written[0].Op).Elem().FieldByName("Code").Interface()
			if code != ldap.ResultUnavailableCriticalExtension {
				t.Errorf("result code for unsupported control = %v, want unavailableCriticalExtension", code)
			}
		})
	}

	t.Run("AbandonUnsupportedCriticalIgnored", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		var called bool
		mux.HandleAbandon(func(context.Context, *ldap.AbandonRequest) {
			called = true
		}, optA)

		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.AbandonRequest{MessageID: 5},
			Controls: []ldap.Control{{Type: oidCtrlNo, Critical: true}},
		})
		if called {
			t.Fatal("Abandon handler was called with unsupported critical control")
		}
		if len(w.written) != 0 {
			t.Fatalf("wrote %d responses for Abandon, want 0", len(w.written))
		}
	})

	t.Run("UnbindCriticalityIgnored", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		var called bool
		mux.HandleUnbind(func(context.Context, *ldap.UnbindRequest) {
			called = true
		})

		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.UnbindRequest{},
			Controls: []ldap.Control{{Type: oidCtrlNo, Critical: true}},
		})
		if !called {
			t.Fatal("Unbind handler was not called despite RFC 4511 ignoring criticality")
		}
	})

	t.Run("UnregisteredPrecedesControlCheck", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.AddRequest{Entry: "cn=x"},
			Controls: []ldap.Control{{Type: oidCtrlNo, Critical: true}},
		})
		if len(w.written) != 1 {
			t.Fatalf("wrote %d responses, want 1", len(w.written))
		}
		if ar, ok := w.written[0].Op.(*ldap.AddResponse); !ok || ar.Code != ldap.ResultUnwillingToPerform {
			t.Fatalf("response = %#v, want ResultUnwillingToPerform", w.written[0].Op)
		}

		w = &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       2,
			Op:       &ldap.ExtendedRequest{Name: oidExt},
			Controls: []ldap.Control{{Type: oidCtrlNo, Critical: true}},
		})
		if len(w.written) != 1 {
			t.Fatalf("wrote %d responses, want 1", len(w.written))
		}
		if er, ok := w.written[0].Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultProtocolError {
			t.Fatalf("response = %#v, want ResultProtocolError", w.written[0].Op)
		}
	})

	t.Run("ReregisterReplacesControls", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		var called bool
		mux.HandleAdd(func(context.Context, *ldap.AddRequest) error { return nil }, optA)
		mux.HandleAdd(func(context.Context, *ldap.AddRequest) error {
			called = true
			return nil
		})

		w := &fakeResponseWriter{}
		mux.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.AddRequest{Entry: "cn=x"},
			Controls: []ldap.Control{{Type: oidCtrlA, Critical: true}},
		})
		if called {
			t.Fatal("handler was called with control from replaced registration")
		}
		if ar, ok := w.written[0].Op.(*ldap.AddResponse); !ok || ar.Code != ldap.ResultUnavailableCriticalExtension {
			t.Fatalf("response = %#v, want ResultUnavailableCriticalExtension", w.written[0].Op)
		}
	})
}

func TestServeMux_PanicsOnInvalidRegistration(t *testing.T) {
	t.Parallel()

	dummyExt := func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, nil //nolint:nilnil // Dummy handler; registration panics before it can run.
	}
	var nilExt func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error)

	tests := map[string]func(*ldap.ServeMux){
		"NilBind":             func(m *ldap.ServeMux) { m.HandleBind(nil) },
		"NilSearch":           func(m *ldap.ServeMux) { m.HandleSearch(nil) },
		"NilModify":           func(m *ldap.ServeMux) { m.HandleModify(nil) },
		"NilAdd":              func(m *ldap.ServeMux) { m.HandleAdd(nil) },
		"NilDel":              func(m *ldap.ServeMux) { m.HandleDel(nil) },
		"NilModifyDN":         func(m *ldap.ServeMux) { m.HandleModifyDN(nil) },
		"NilCompare":          func(m *ldap.ServeMux) { m.HandleCompare(nil) },
		"NilExtended":         func(m *ldap.ServeMux) { m.HandleExtended("1.2.3", nilExt) },
		"EmptyOID":            func(m *ldap.ServeMux) { m.HandleExtended("", dummyExt) },
		"InvalidOID":          func(m *ldap.ServeMux) { m.HandleExtended("not.an.oid", dummyExt) },
		"NilUnbind":           func(m *ldap.ServeMux) { m.HandleUnbind(nil) },
		"NilAbandon":          func(m *ldap.ServeMux) { m.HandleAbandon(nil) },
		"EmptyControlOID":     func(*ldap.ServeMux) { ldap.SupportedControls("") },
		"InvalidControlOID":   func(*ldap.ServeMux) { ldap.SupportedControls("1.2.3", "bad") },
		"SingleArcControlOID": func(*ldap.ServeMux) { ldap.SupportedControls("1") },
	}
	for name, register := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mux ldap.ServeMux
			assertPanics(t, func() { register(&mux) })
		})
	}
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

func TestServeMux_TypedExtended(t *testing.T) {
	t.Parallel()

	var mux ldap.ServeMux
	mux.HandleExtended(testExtOID, func(_ context.Context, req *testExtReq) (*testExtResp, error) {
		switch req.Payload {
		case "empty":
			return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
		case "marshal-fail":
			return &testExtResp{Fail: true}, nil
		case "ldap-err":
			return nil, ldap.Errorf(ldap.ResultUnwillingToPerform, "nope")
		default:
			return &testExtResp{Payload: "ok:" + req.Payload}, nil
		}
	})

	tests := map[string]struct {
		value    string
		wantCode ldap.ResultCode
		wantVal  string
	}{
		"Success": {
			value:    "hi",
			wantCode: ldap.ResultSuccess,
			wantVal:  "ok:hi",
		},
		"NilRespReturnsSuccess": {
			value:    "empty",
			wantCode: ldap.ResultSuccess,
		},
		"DecodeErrorReturnsProtocolError": {
			value:    "bad",
			wantCode: ldap.ResultProtocolError,
		},
		"HandlerLDAPError": {
			value:    "ldap-err",
			wantCode: ldap.ResultUnwillingToPerform,
		},
		"MarshalErrorReturnsOther": {
			value:    "marshal-fail",
			wantCode: ldap.ResultOther,
		},
	}

	ln := startServer(t, &ldap.Server{Handler: &mux, ErrorLog: slog.New(slog.DiscardHandler)})
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := dialServer(t, ln)
			got := roundTrip(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.ExtendedRequest{Name: testExtOID, Value: []byte(tc.value)},
			})
			er, ok := got.Op.(*ldap.ExtendedResponse)
			if !ok {
				t.Fatalf("response = %T, want *ExtendedResponse", got.Op)
			}
			if er.Code != tc.wantCode {
				t.Fatalf("Code = %v, want %v (msg=%q)", er.Code, tc.wantCode, er.DiagnosticMessage)
			}
			if tc.wantVal != "" && string(er.Value) != tc.wantVal {
				t.Fatalf("Value = %q, want %q", er.Value, tc.wantVal)
			}
		})
	}
}

func TestServeMux_UpgradeAfterResponse(t *testing.T) {
	t.Parallel()

	t.Run("HandleBindSuccessModes", func(t *testing.T) {
		t.Parallel()

		tests := map[string]func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error){
			"ExplicitSuccess": func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					return &xorConn{Conn: nc, mask: 0x5a}, nil
				})
				return &ldap.BindResponse{
					Code:            ldap.ResultSuccess,
					ServerSASLCreds: []byte("sig"),
				}, nil
			},
			"NilNilSuccess": func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					return &xorConn{Conn: nc, mask: 0x5a}, nil
				})
				return nil, nil //nolint:nilnil // HandleBind (nil, nil) returns ResultSuccess.
			},
			"ErrorWithResultSuccess": func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					return &xorConn{Conn: nc, mask: 0x5a}, nil
				})
				return nil, &ldap.Error{Code: ldap.ResultSuccess}
			},
		}

		for name, bindFn := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var mux ldap.ServeMux
				mux.HandleBind(bindFn)
				mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

				c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux}))

				// BindResponse must arrive unwrapped.
				resp := roundTrip(t, c, ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
				})
				if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
					t.Fatalf("Bind response = %#v, want ResultSuccess", resp.Op)
				}

				// Upgrade client to matching xorConn; subsequent DelRequest must succeed.
				if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
					return &xorConn{Conn: nc, mask: 0x5a}, nil
				}); err != nil {
					t.Fatalf("client Upgrade() error = %v", err)
				}
				delResp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a"}})
				if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
					t.Fatalf("Del response after upgrade = %#v, want ResultSuccess", delResp.Op)
				}
			})
		}
	})

	t.Run("SkippedOnNonSuccess", func(t *testing.T) {
		t.Parallel()

		tests := map[string]struct {
			bindFn   func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error)
			wantCode ldap.ResultCode
		}{
			"SASLBindInProgress": {
				bindFn: func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
					return &ldap.BindResponse{Code: ldap.ResultSASLBindInProgress}, nil
				},
				wantCode: ldap.ResultSASLBindInProgress,
			},
			"LDAPError": {
				bindFn: func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
					return nil, &ldap.Error{Code: ldap.ResultInvalidCredentials}
				},
				wantCode: ldap.ResultInvalidCredentials,
			},
			"UnexpectedError": {
				bindFn: func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
					return nil, errors.New("boom")
				},
				wantCode: ldap.ResultOther,
			},
			"WriteEncodeError": {
				bindFn: func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
					// Non-nil empty Referral violates RFC 4511 SIZE (1..MAX), causing *EncodeError.
					return &ldap.BindResponse{Code: ldap.ResultSuccess, Referral: []ldap.URI{}}, nil
				},
				wantCode: ldap.ResultOther,
			},
		}

		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var called atomic.Bool
				var mux ldap.ServeMux
				mux.HandleBind(func(ctx context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
					ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
						called.Store(true)
						return &xorConn{Conn: nc, mask: 0x5a}, nil
					})
					return tc.bindFn(ctx, req)
				})
				mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

				c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux, ErrorLog: slog.New(slog.DiscardHandler)}))
				resp := roundTrip(t, c, ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
				})
				if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != tc.wantCode {
					t.Fatalf("Bind response = %#v, want %v", resp.Op, tc.wantCode)
				}
				if called.Load() {
					t.Fatal("upgrade callback called on non-success response")
				}
				// Session must still speak cleartext.
				delResp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a"}})
				if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
					t.Fatalf("Del response = %#v, want ResultSuccess", delResp.Op)
				}
			})
		}
	})

	t.Run("UpgradeFailureClosesSession", func(t *testing.T) {
		t.Parallel()

		tests := map[string]func(net.Conn) (net.Conn, error){
			"CallbackError": func(net.Conn) (net.Conn, error) {
				return nil, errors.New("wrap failed")
			},
			"NilConn": func(net.Conn) (net.Conn, error) {
				return nil, nil //nolint:nilnil // Intentional nil connection failure case.
			},
		}

		for name, fn := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				var mux ldap.ServeMux
				mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
					ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, fn)
					return &ldap.BindResponse{Code: ldap.ResultSuccess}, nil
				})
				c := dialServer(t, startServer(t, &ldap.Server{Handler: &mux, ErrorLog: slog.New(slog.DiscardHandler)}))
				resp := roundTrip(t, c, ldap.Message{
					ID: 1,
					Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
				})
				if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
					t.Fatalf("Bind response = %#v, want ResultSuccess", resp.Op)
				}
				if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
					t.Fatalf("ReadMessage() after failed upgrade error = %v, want io.EOF", err)
				}
			})
		}
	})

	t.Run("WrappedResponseWriterOutsideProtocolDefaults", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
			ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
				return &xorConn{Conn: nc, mask: 0x33}, nil
			})
			return &ldap.BindResponse{Code: ldap.ResultSuccess}, nil
		})
		mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

		type wrapWriter struct{ ldap.ResponseWriter }
		outer := ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			ldap.ProtocolDefaults(&mux).ServeLDAP(ctx, wrapWriter{w}, msg)
		})

		c := dialServer(t, startServer(t, &ldap.Server{
			DisableProtocolDefaults: true,
			Handler:                 outer,
		}))
		resp := roundTrip(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
		})
		if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
			t.Fatalf("Bind response = %#v, want ResultSuccess", resp.Op)
		}
		if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
			return &xorConn{Conn: nc, mask: 0x33}, nil
		}); err != nil {
			t.Fatalf("client Upgrade() error = %v", err)
		}
		delResp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a"}})
		if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
			t.Fatalf("Del response = %#v, want ResultSuccess", delResp.Op)
		}
	})

	t.Run("MiddlewareInsideProtocolDefaults", func(t *testing.T) {
		t.Parallel()

		t.Run("UpgradeCompletesBeforeWriteResponseReturns", func(t *testing.T) {
			t.Parallel()

			const mask byte = 0x5a
			var mux ldap.ServeMux
			mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					return &xorConn{Conn: nc, mask: mask}, nil
				})
				return &ldap.BindResponse{Code: ldap.ResultSuccess}, nil
			})
			mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

			wrapped := ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				mux.ServeLDAP(ctx, &notifyAfterBindWriter{ResponseWriter: w, sess: ldap.SessionFromContext(ctx)}, msg)
			})

			noticeCh := make(chan string, 1)
			ln := startServer(t, &ldap.Server{Handler: wrapped})
			sess, err := ldap.NewClientSession(t.Context(), ln.dial(t), &ldap.ClientSessionConfig{
				OnNotification: func(resp *ldap.ExtendedResponse, _ []ldap.Control) {
					noticeCh <- string(resp.Value)
				},
			})
			if err != nil {
				t.Fatalf("NewClientSession() error = %v", err)
			}
			defer sess.Close()

			if _, err := sess.BindAndUpgrade(t.Context(), &ldap.BindRequest{
				Authentication: &ldap.SASLCredentials{Mechanism: "TEST"},
			}, func(nc net.Conn, _ *ldap.BindResponse) (net.Conn, error) {
				return &xorConn{Conn: nc, mask: mask}, nil
			}); err != nil {
				t.Fatalf("BindAndUpgrade() error = %v", err)
			}

			// The notification written immediately after WriteResponse returned must arrive over the upgraded layer.
			if got := <-noticeCh; got != "post-upgrade" {
				t.Fatalf("notification value = %q, want %q", got, "post-upgrade")
			}
			client := &ldap.Client{Transport: sess}
			if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=after"}); err != nil {
				t.Fatalf("Del() after BindAndUpgrade error = %v", err)
			}
		})

		t.Run("RewrittenResultSkipsUpgrade", func(t *testing.T) {
			t.Parallel()

			var called atomic.Bool
			var mux ldap.ServeMux
			mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
				ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
					called.Store(true)
					return &xorConn{Conn: nc, mask: 0x5a}, nil
				})
				return &ldap.BindResponse{Code: ldap.ResultSuccess}, nil
			})
			mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

			rewriter := ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				mux.ServeLDAP(ctx, &rewriteBindWriter{ResponseWriter: w}, msg)
			})

			c := dialServer(t, startServer(t, &ldap.Server{Handler: rewriter}))
			resp := roundTrip(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SASLCredentials{Mechanism: "TEST"}},
			})
			if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultInvalidCredentials {
				t.Fatalf("Bind response = %#v, want ResultInvalidCredentials", resp.Op)
			}
			if called.Load() {
				t.Fatal("upgrade callback called after middleware rewrote ResultSuccess to ResultInvalidCredentials")
			}
			delResp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a"}})
			if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
				t.Fatalf("Del response = %#v, want ResultSuccess", delResp.Op)
			}
		})
	})

	t.Run("SynchronousExtended", func(t *testing.T) {
		t.Parallel()

		const upgradeOID ldap.OID = "1.2.3.4.99"
		var mux ldap.ServeMux
		mux.HandleExtended(upgradeOID, func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
			ldap.SessionFromContext(ctx).UpgradeAfterResponse(ctx, func(nc net.Conn) (net.Conn, error) {
				return &xorConn{Conn: nc, mask: 0x77}, nil
			})
			return &ldap.ExtendedResponse{Code: ldap.ResultSuccess}, nil
		})
		mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

		c := dialServer(t, startServer(t, &ldap.Server{
			Handler: &mux,
			Synchronous: func(msg ldap.Message) bool {
				ext, ok := msg.Op.(*ldap.ExtendedRequest)
				return ok && ext.Name == upgradeOID
			},
		}))
		resp := roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: upgradeOID}})
		if er, ok := resp.Op.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultSuccess {
			t.Fatalf("Extended response = %#v, want ResultSuccess", resp.Op)
		}
		if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
			return &xorConn{Conn: nc, mask: 0x77}, nil
		}); err != nil {
			t.Fatalf("client Upgrade() error = %v", err)
		}
		delResp := roundTrip(t, c, ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a"}})
		if dr, ok := delResp.Op.(*ldap.DelResponse); !ok || dr.Code != ldap.ResultSuccess {
			t.Fatalf("Del response = %#v, want ResultSuccess", delResp.Op)
		}
	})
}

type notifyAfterBindWriter struct {
	ldap.ResponseWriter
	sess *ldap.ServerSession
}

func (w *notifyAfterBindWriter) WriteResponse(resp ldap.ResponseOp, controls ...ldap.Control) error {
	err := w.ResponseWriter.WriteResponse(resp, controls...)
	if err == nil {
		if _, ok := resp.(*ldap.BindResponse); ok {
			_ = w.sess.Notify(&ldap.ExtendedResponse{Name: "1.2.3.4", Value: []byte("post-upgrade")})
		}
	}
	return err
}

type rewriteBindWriter struct{ ldap.ResponseWriter }

func (w *rewriteBindWriter) WriteResponse(resp ldap.ResponseOp, controls ...ldap.Control) error {
	if _, ok := resp.(*ldap.BindResponse); ok {
		return w.ResponseWriter.WriteResponse(&ldap.BindResponse{Code: ldap.ResultInvalidCredentials}, controls...)
	}
	return w.ResponseWriter.WriteResponse(resp, controls...)
}
