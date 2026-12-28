package ldap_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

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

	const (
		oidEcho    ldap.OID = "1.3.6.1.4.1.99999.1"
		oidNilResp ldap.OID = "1.3.6.1.4.1.99999.2"
		oidErr     ldap.OID = "1.3.6.1.4.1.99999.3"
	)

	var (
		mux         ldap.ServeMux
		unbindSeen  = make(chan struct{}, 1)
		abandonSeen = make(chan ldap.MessageID, 1)
	)

	mux.HandleBind(func(_ context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
		switch req.Name {
		case "cn=sasl":
			return &ldap.BindResponse{
				Code:            ldap.ResultSASLBindInProgress,
				ServerSASLCreds: []byte("challenge"),
			}, nil
		case "cn=bad":
			return nil, &ldap.Error{Code: ldap.ResultInvalidCredentials}
		default:
			return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
		}
	})
	mux.HandleModify(func(_ context.Context, req *ldap.ModifyRequest) error {
		if req.Object != "cn=mod" {
			return &ldap.Error{
				Code:              ldap.ResultNoSuchObject,
				MatchedDN:         "dc=example,dc=com",
				DiagnosticMessage: "entry not found",
				Referral:          []ldap.URI{"ldap://ref.example.com"},
			}
		}
		return nil
	})
	mux.HandleAdd(func(_ context.Context, _ *ldap.AddRequest) error { return nil })
	mux.HandleDel(func(_ context.Context, _ *ldap.DelRequest) error { return nil })
	mux.HandleModifyDN(func(_ context.Context, _ *ldap.ModifyDNRequest) error { return nil })
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		if req.Entry == "cn=missing" {
			return false, &ldap.Error{Code: ldap.ResultNoSuchObject}
		}
		return string(req.AVA.Value) == "yes", nil
	})
	mux.HandleExtended(oidEcho, func(_ context.Context, req *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return &ldap.ExtendedResponse{
			Code:  ldap.ResultSuccess,
			Name:  req.Name,
			Value: append([]byte("echo:"), req.Value...),
		}, nil
	})
	mux.HandleExtended(oidNilResp, func(_ context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
	})
	mux.HandleExtended(oidErr, func(_ context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		return nil, &ldap.Error{Code: ldap.ResultOperationsError}
	})
	mux.HandleUnbind(func(_ context.Context, _ *ldap.UnbindRequest) {
		unbindSeen <- struct{}{}
	})
	mux.HandleAbandon(func(_ context.Context, req *ldap.AbandonRequest) {
		abandonSeen <- req.MessageID
	})

	tests := map[string]struct {
		op   ldap.Request
		want ldap.Response
	}{
		"BindNilReturnsSuccess": {
			op:   &ldap.BindRequest{Version: 3, Name: "cn=simple", Authentication: &ldap.SimpleAuth{}},
			want: &ldap.BindResponse{Code: ldap.ResultSuccess},
		},
		"BindCustomResponse": {
			op:   &ldap.BindRequest{Version: 3, Name: "cn=sasl", Authentication: &ldap.SASLCredentials{Mechanism: "PLAIN"}},
			want: &ldap.BindResponse{Code: ldap.ResultSASLBindInProgress, ServerSASLCreds: []byte("challenge")},
		},
		"BindError": {
			op:   &ldap.BindRequest{Version: 3, Name: "cn=bad", Authentication: &ldap.SimpleAuth{}},
			want: &ldap.BindResponse{Code: ldap.ResultInvalidCredentials},
		},
		"ModifySuccess": {
			op:   &ldap.ModifyRequest{Object: "cn=mod"},
			want: &ldap.ModifyResponse{Code: ldap.ResultSuccess},
		},
		"ModifyError": {
			op: &ldap.ModifyRequest{Object: "cn=missing"},
			want: &ldap.ModifyResponse{
				Code:              ldap.ResultNoSuchObject,
				MatchedDN:         "dc=example,dc=com",
				DiagnosticMessage: "entry not found",
				Referral:          []ldap.URI{"ldap://ref.example.com"},
			},
		},
		"AddSuccess": {
			op:   &ldap.AddRequest{Entry: "cn=add"},
			want: &ldap.AddResponse{Code: ldap.ResultSuccess},
		},
		"DelSuccess": {
			op:   &ldap.DelRequest{Entry: "cn=del"},
			want: &ldap.DelResponse{Code: ldap.ResultSuccess},
		},
		"ModifyDNSuccess": {
			op:   &ldap.ModifyDNRequest{Entry: "cn=old", NewRDN: "cn=new"},
			want: &ldap.ModifyDNResponse{Code: ldap.ResultSuccess},
		},
		"CompareTrue": {
			op:   &ldap.CompareRequest{Entry: "cn=x", AVA: ldap.AttributeValueAssertion{Attribute: "a", Value: []byte("yes")}},
			want: &ldap.CompareResponse{Code: ldap.ResultCompareTrue},
		},
		"CompareFalse": {
			op:   &ldap.CompareRequest{Entry: "cn=x", AVA: ldap.AttributeValueAssertion{Attribute: "a", Value: []byte("no")}},
			want: &ldap.CompareResponse{Code: ldap.ResultCompareFalse},
		},
		"CompareError": {
			op:   &ldap.CompareRequest{Entry: "cn=missing", AVA: ldap.AttributeValueAssertion{Attribute: "a", Value: []byte("yes")}},
			want: &ldap.CompareResponse{Code: ldap.ResultNoSuchObject},
		},
		"ExtendedCustomResponse": {
			op:   &ldap.ExtendedRequest{Name: oidEcho, Value: []byte("hi")},
			want: &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: oidEcho, Value: []byte("echo:hi")},
		},
		"ExtendedNilReturnsSuccess": {
			op:   &ldap.ExtendedRequest{Name: oidNilResp},
			want: &ldap.ExtendedResponse{Code: ldap.ResultSuccess},
		},
		"ExtendedError": {
			op:   &ldap.ExtendedRequest{Name: oidErr},
			want: &ldap.ExtendedResponse{Code: ldap.ResultOperationsError},
		},
		"ExtendedUnregistered": {
			op:   &ldap.ExtendedRequest{Name: "1.3.6.1.4.1.99999.99"},
			want: &ldap.ExtendedResponse{Code: ldap.ResultProtocolError},
		},
	}

	ln := startServer(t, &ldap.Server{Handler: &mux})
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := dialServer(t, ln)
			got := roundTrip(t, c, ldap.Message{ID: 1, Op: tc.op})
			if !reflect.DeepEqual(got.Op, tc.want) {
				t.Errorf("response = %#v, want %#v", got.Op, tc.want)
			}
		})
	}

	t.Run("AbandonAndUnbind", func(t *testing.T) {
		t.Parallel()
		c := dialServer(t, ln)
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.AbandonRequest{MessageID: 99}})
		if got := <-abandonSeen; got != 99 {
			t.Fatalf("Abandon saw %d, want 99", got)
		}
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.UnbindRequest{}})
		<-unbindSeen
	})
}

func TestServeMux_Search(t *testing.T) {
	t.Parallel()

	entryCtrl := ldap.Control{Type: "1.2.3.4", Value: []byte("e")}
	refCtrl := ldap.Control{Type: "1.2.3.5", Value: []byte("r")}
	doneCtrl := ldap.Control{Type: "1.2.3.6", Value: []byte("d")}

	var mux ldap.ServeMux
	mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, req *ldap.SearchRequest) error {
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

	tests := map[string]struct {
		sizeLimit uint32
		wantCode  ldap.ResultCode
	}{
		"Success":        {sizeLimit: 0, wantCode: ldap.ResultSuccess},
		"SizeLimitError": {sizeLimit: 1, wantCode: ldap.ResultSizeLimitExceeded},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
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
		ldap.AddResponseControl(ctx)
		ldap.AddResponseControl(ctx, respCtrl1)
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

	cases := map[string]struct {
		val      string
		wantCode ldap.ResultCode
	}{
		"Success": {"ok", ldap.ResultSuccess},
		"Error":   {"fail", ldap.ResultInvalidCredentials},
	}
	for name, tc := range cases {
		t.Run("ControlsAndIntermediate/"+name, func(t *testing.T) {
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

				ldap.AddResponseControl(ctx)
				ldap.AddResponseControl(ctx, respCtrl1)
				ldap.AddResponseControl(ctx, respCtrl2)

				if string(req.Value) == "fail" {
					return nil, &ldap.Error{Code: ldap.ResultInvalidCredentials}
				}
				return &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: oidExt}, nil
			}, ldap.SupportedControls(reqCtrl.Type))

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

	noRespOps := map[string]ldap.Request{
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

	// Mutating the caller's slice after creating the option must not affect it.
	optOIDs := []ldap.OID{oidCtrlA}
	optA := ldap.SupportedControls(optOIDs...)
	optOIDs[0] = oidCtrlNo
	optB := ldap.SupportedControls(oidCtrlB)

	ops := map[string]struct {
		op       ldap.Request
		register func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption)
		wantCode func(resp ldap.Response) (ldap.ResultCode, bool)
	}{
		"Bind": {
			op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleBind(func(context.Context, *ldap.BindRequest) (*ldap.BindResponse, error) {
					*called = true
					return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.BindResponse)
				return v.Code, ok
			},
		},
		"Search": {
			op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleSearch(func(context.Context, ldap.SearchWriter, *ldap.SearchRequest) error {
					*called = true
					return nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.SearchResultDone)
				return v.Code, ok
			},
		},
		"Modify": {
			op: &ldap.ModifyRequest{Object: "cn=x"},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleModify(func(context.Context, *ldap.ModifyRequest) error {
					*called = true
					return nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.ModifyResponse)
				return v.Code, ok
			},
		},
		"Add": {
			op: &ldap.AddRequest{Entry: "cn=x"},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleAdd(func(context.Context, *ldap.AddRequest) error {
					*called = true
					return nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.AddResponse)
				return v.Code, ok
			},
		},
		"Del": {
			op: &ldap.DelRequest{Entry: "cn=x"},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleDel(func(context.Context, *ldap.DelRequest) error {
					*called = true
					return nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.DelResponse)
				return v.Code, ok
			},
		},
		"ModifyDN": {
			op: &ldap.ModifyDNRequest{Entry: "cn=x", NewRDN: "cn=y"},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleModifyDN(func(context.Context, *ldap.ModifyDNRequest) error {
					*called = true
					return nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.ModifyDNResponse)
				return v.Code, ok
			},
		},
		"Compare": {
			op: &ldap.CompareRequest{Entry: "cn=x"},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleCompare(func(context.Context, *ldap.CompareRequest) (bool, error) {
					*called = true
					return true, nil
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.CompareResponse)
				return v.Code, ok
			},
		},
		"Extended": {
			op: &ldap.ExtendedRequest{Name: oidExt},
			register: func(m *ldap.ServeMux, called *bool, opts ...ldap.HandleOption) {
				m.HandleExtended(oidExt, func(context.Context, *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
					*called = true
					return nil, nil //nolint:nilnil // HandleExtended interprets (nil, nil) as ResultSuccess.
				}, opts...)
			},
			wantCode: func(r ldap.Response) (ldap.ResultCode, bool) {
				v, ok := r.(*ldap.ExtendedResponse)
				return v.Code, ok
			},
		},
	}

	for name, opCase := range ops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scenarios := map[string]struct {
				opts       []ldap.HandleOption
				controls   []ldap.Control
				wantCalled bool
				wantErr    bool
			}{
				"UnsupportedCriticalRejected": {
					opts:       []ldap.HandleOption{optA},
					controls:   []ldap.Control{{Type: oidCtrlNo, Critical: true}},
					wantCalled: false,
					wantErr:    true,
				},
				"SupportedCriticalAllowed": {
					opts:       []ldap.HandleOption{optA, {}, optB},
					controls:   []ldap.Control{{Type: oidCtrlA, Critical: true}, {Type: oidCtrlB, Critical: true}},
					wantCalled: true,
				},
				"MixedSupportedAndUnsupportedRejected": {
					opts:       []ldap.HandleOption{optA},
					controls:   []ldap.Control{{Type: oidCtrlA, Critical: true}, {Type: oidCtrlNo, Critical: true}},
					wantCalled: false,
					wantErr:    true,
				},
				"NonCriticalUnsupportedAllowed": {
					controls:   []ldap.Control{{Type: oidCtrlNo, Critical: false}},
					wantCalled: true,
				},
			}

			for sname, sc := range scenarios {
				t.Run(sname, func(t *testing.T) {
					t.Parallel()

					var mux ldap.ServeMux
					var called bool
					opCase.register(&mux, &called, sc.opts...)

					w := &fakeResponseWriter{}
					mux.ServeLDAP(t.Context(), w, ldap.Message{
						ID:       1,
						Op:       opCase.op,
						Controls: sc.controls,
					})

					if called != sc.wantCalled {
						t.Fatalf("handler called = %t, want %t", called, sc.wantCalled)
					}
					if len(w.written) != 1 {
						t.Fatalf("wrote %d responses, want 1", len(w.written))
					}
					code, ok := opCase.wantCode(w.written[0].resp)
					if !ok {
						t.Fatalf("response type = %T, unexpected", w.written[0].resp)
					}
					if sc.wantErr && code != ldap.ResultUnavailableCriticalExtension {
						t.Fatalf("result code = %v, want unavailableCriticalExtension", code)
					}
					if !sc.wantErr && code == ldap.ResultUnavailableCriticalExtension {
						t.Fatalf("result code = %v, want handler success", code)
					}
				})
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
		if ar, ok := w.written[0].resp.(*ldap.AddResponse); !ok || ar.Code != ldap.ResultUnwillingToPerform {
			t.Fatalf("response = %#v, want ResultUnwillingToPerform", w.written[0].resp)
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
		if er, ok := w.written[0].resp.(*ldap.ExtendedResponse); !ok || er.Code != ldap.ResultProtocolError {
			t.Fatalf("response = %#v, want ResultProtocolError", w.written[0].resp)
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
		if ar, ok := w.written[0].resp.(*ldap.AddResponse); !ok || ar.Code != ldap.ResultUnavailableCriticalExtension {
			t.Fatalf("response = %#v, want ResultUnavailableCriticalExtension", w.written[0].resp)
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

	logger, logBuf := newTestLogger()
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

	ln := startServer(t, &ldap.Server{Handler: &mux, ErrorLog: logger})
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

	t.Cleanup(func() {
		if !strings.Contains(logBuf.String(), "marshal failed") {
			t.Errorf("ErrorLog = %q, want marshal failure logged", logBuf.String())
		}
	})
}
