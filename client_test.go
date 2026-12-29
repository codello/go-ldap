package ldap_test

import (
	"context"
	"errors"
	"iter"
	"reflect"
	"slices"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
	"codello.dev/ldap/filter"
)

func TestClient_Results(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	tests := map[string]func(*ldap.Client) error{
		"Add":      func(c *ldap.Client) error { return c.Add(ctx, &ldap.AddRequest{}) },
		"Modify":   func(c *ldap.Client) error { return c.Modify(ctx, &ldap.ModifyRequest{}) },
		"Del":      func(c *ldap.Client) error { return c.Del(ctx, &ldap.DelRequest{}) },
		"ModifyDN": func(c *ldap.Client) error { return c.ModifyDN(ctx, &ldap.ModifyDNRequest{}) },
	}
	for name, call := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if err := call(&ldap.Client{Transport: respond(ldap.Result{})}); err != nil {
				t.Errorf("error = %v, want nil", err)
			}
			want := ldap.Result{Code: ldap.ResultNoSuchObject, DiagnosticMessage: "missing"}
			err := call(&ldap.Client{Transport: respond(want)})
			if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || !reflect.DeepEqual(ldapErr.Result, want) {
				t.Errorf("error = %#v, want *ldap.Error with %+v", err, want)
			}
		})
	}
}

// respond returns a [ldap.RoundTripperFunc] that answers each request with res.
func respond(res ldap.Result) ldap.RoundTripperFunc {
	return ldap.RoundTripperFunc(func(_ context.Context, req ldap.Request, _ ...ldap.Control) iter.Seq2[ldap.Message, error] {
		return func(yield func(ldap.Message, error) bool) {
			w := &fakeResponseWriter{}
			err := ldap.WriteResult(w, req, res)
			yield(w.written[0], err)
		}
	})
}

func TestClient_Compare(t *testing.T) {
	t.Parallel()

	tests := map[ldap.ResultCode]struct {
		want    bool
		wantErr bool
	}{
		ldap.ResultCompareTrue:  {want: true},
		ldap.ResultCompareFalse: {want: false},
		ldap.ResultNoSuchObject: {wantErr: true},
	}
	for code, tc := range tests {
		client := &ldap.Client{Transport: respond(ldap.Result{Code: code})}
		got, err := client.Compare(t.Context(), &ldap.CompareRequest{})
		ldapErr, isErr := errors.AsType[*ldap.Error](err)
		if got != tc.want || isErr != tc.wantErr || (isErr && ldapErr.Code != code) {
			t.Errorf("Compare() with %v = (%t, %v), want %t, error %t", code, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestClient_Extended(t *testing.T) {
	t.Parallel()

	resp := &ldap.ExtendedResponse{Code: ldap.ResultOperationsError, Name: testExtOID, Value: []byte("pong")}
	client := &ldap.Client{Transport: ldap.RoundTripperFunc(func(context.Context, ldap.Request, ...ldap.Control) iter.Seq2[ldap.Message, error] {
		return func(yield func(ldap.Message, error) bool) { yield(ldap.Message{Op: resp}, nil) }
	})}
	req := &ldap.ExtendedRequest{Name: testExtOID}

	if got, err := client.Extended[testExtResp](t.Context(), req); err != nil || got.Payload != "pong" {
		t.Errorf("Extended[testExtResp]() = (%+v, %v), want payload pong", got, err)
	}
	// The interpretation of the result code is left to the response type.
	if got, err := client.Extended[ldap.ExtendedResponse](t.Context(), req); err != nil || !reflect.DeepEqual(got, resp) {
		t.Errorf("Extended[ExtendedResponse]() = (%+v, %v), want %+v", got, err, resp)
	}
}

func TestClient_Search(t *testing.T) {
	t.Parallel()

	t.Run("Collect entries, references, and controls", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			pr, ok, err := ldap.LookupControl[control.PagedResults](ldap.RequestControls(ctx))
			if err != nil {
				return ldap.Errorf(ldap.ResultProtocolError, "bad paged control")
			}
			if !ok || pr.Size != 2 {
				return ldap.Errorf(ldap.ResultProtocolError, "expected paged size 2")
			}
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=one"}); err != nil {
				return err
			}
			if err := w.WriteReference(&ldap.SearchResultReference{
				URIs: []ldap.URI{"ldap://ref.example.com/dc=example,dc=com"},
			}); err != nil {
				return err
			}
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=two"}); err != nil {
				return err
			}
			respCtrl, err := (control.PagedResults{Size: 10, Cookie: []byte("next")}).MarshalControl()
			if err != nil {
				return err
			}
			ldap.AddResponseControl(ctx, respCtrl)
			return nil
		}, ldap.SupportedControls(control.OIDPagedResults))

		ln := startServer(t, &ldap.Server{Handler: mux})
		client := &ldap.Client{Transport: dialClientSession(t, ln)}

		var optCtrls []ldap.Control
		s := client.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		},
			ldap.WithControls(control.PagedResults{Size: 2}),
			ldap.ResponseControls(&optCtrls),
		)

		entries, err := s.Collect()
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		if len(entries) != 2 || entries[0].ObjectName != "cn=one" || entries[1].ObjectName != "cn=two" {
			t.Fatalf("entries = %+v, want [cn=one cn=two]", entries)
		}
		if wantRefs := []ldap.URI{"ldap://ref.example.com/dc=example,dc=com"}; !slices.Equal(s.References(), wantRefs) {
			t.Fatalf("References() = %v, want %v", s.References(), wantRefs)
		}

		pr, ok, err := ldap.LookupControl[control.PagedResults](s.Controls())
		if err != nil || !ok || pr.Size != 10 || string(pr.Cookie) != "next" {
			t.Fatalf("Controls() paged = (%+v, %v, %v), want Size=10 Cookie=next", pr, ok, err)
		}
		if len(optCtrls) != 1 || optCtrls[0].Type != control.OIDPagedResults {
			t.Fatalf("ResponseControls option = %+v, want paged results", optCtrls)
		}

		// Second consumption must return an error.
		if _, err := s.Collect(); err == nil {
			t.Fatal("second Collect() error = nil, want error")
		}
	})

	t.Run("Search does not call RoundTrip until consumed", func(t *testing.T) {
		t.Parallel()
		called := false
		rt := ldap.RoundTripperFunc(func(_ context.Context, _ ldap.Request, _ ...ldap.Control) iter.Seq2[ldap.Message, error] {
			called = true
			return func(yield func(ldap.Message, error) bool) {
				yield(ldap.Message{Op: &ldap.SearchResultDone{}}, nil)
			}
		})
		c := &ldap.Client{Transport: rt}
		s := c.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		})
		if called {
			t.Fatal("Search() called RoundTrip before consumption")
		}
		if _, err := s.Collect(); err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		if !called {
			t.Fatal("Collect() did not call RoundTrip")
		}
	})

	t.Run("Collect preserves partial entries on SizeLimitExceeded", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(_ context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=1"}); err != nil {
				return err
			}
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=2"}); err != nil {
				return err
			}
			return ldap.Errorf(ldap.ResultSizeLimitExceeded, "limit reached")
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		client := &ldap.Client{Transport: dialClientSession(t, ln)}

		entries, err := client.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		}).Collect()
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultSizeLimitExceeded {
			t.Fatalf("Collect() error = %v, want ResultSizeLimitExceeded", err)
		}
		if len(entries) != 2 || entries[0].ObjectName != "cn=1" || entries[1].ObjectName != "cn=2" {
			t.Fatalf("partial entries = %+v, want [cn=1 cn=2]", entries)
		}
	})

	t.Run("Messages preserves wire order, intermediate responses, and per-entry controls", func(t *testing.T) {
		t.Parallel()
		entryCtrl := ldap.Control{Type: "1.2.3.4.1", Value: []byte("sync")}
		interCtrl := ldap.Control{Type: "1.2.3.4.2"}

		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=one"}, entryCtrl); err != nil {
				return err
			}
			if err := ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{
				Name:  "1.2.3.4.3",
				Value: []byte("info"),
			}, interCtrl); err != nil {
				return err
			}
			return nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		client := &ldap.Client{Transport: dialClientSession(t, ln)}

		var kinds []string
		for msg, err := range client.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		}).Messages() {
			if err != nil {
				t.Fatalf("Messages() error = %v", err)
			}
			switch op := msg.Op.(type) {
			case *ldap.SearchResultEntry:
				kinds = append(kinds, "entry:"+op.ObjectName)
				if len(msg.Controls) != 1 || msg.Controls[0].Type != entryCtrl.Type {
					t.Fatalf("entry controls = %+v, want [%+v]", msg.Controls, entryCtrl)
				}
			case *ldap.IntermediateResponse:
				kinds = append(kinds, "inter:"+string(op.Name))
				if len(msg.Controls) != 1 || msg.Controls[0].Type != interCtrl.Type {
					t.Fatalf("intermediate controls = %+v, want [%+v]", msg.Controls, interCtrl)
				}
			case *ldap.SearchResultDone:
				kinds = append(kinds, "done")
			default:
				t.Fatalf("unexpected message %T", op)
			}
		}
		want := []string{"entry:cn=one", "inter:1.2.3.4.3", "done"}
		if !slices.Equal(kinds, want) {
			t.Fatalf("Messages() sequence = %v, want %v", kinds, want)
		}
	})

	t.Run("Messages does not yield context error after SearchResultDone", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(_ context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			return w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=one"})
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		client := &ldap.Client{Transport: dialClientSession(t, ln)}

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var gotDone bool
		for msg, err := range client.Search(ctx, &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		}).Messages() {
			if err != nil {
				t.Fatalf("Messages() unexpected error = %v", err)
			}
			if _, ok := msg.Op.(*ldap.SearchResultDone); ok {
				gotDone = true
				cancel()
			}
		}
		if !gotDone {
			t.Fatal("Messages() did not yield SearchResultDone")
		}
	})
}

type failingControlMarshaler struct{}

func (failingControlMarshaler) MarshalControl() (ldap.Control, error) {
	return ldap.Control{}, errors.New("marshal failed")
}

func TestClient_InvalidControl(t *testing.T) {
	t.Parallel()

	client := &ldap.Client{Transport: ldap.RoundTripperFunc(func(context.Context, ldap.Request, ...ldap.Control) iter.Seq2[ldap.Message, error] {
		t.Error("RoundTrip was called")
		return func(func(ldap.Message, error) bool) {}
	})}
	if err := client.Add(t.Context(), &ldap.AddRequest{}, ldap.WithControls(failingControlMarshaler{})); err == nil {
		t.Error("Add() error = nil, want non-nil")
	}
}

func TestClient_InvalidResponses(t *testing.T) {
	t.Parallel()

	tests := map[string]iter.Seq2[ldap.Message, error]{
		"Missing": func(func(ldap.Message, error) bool) {},
		"WrongType": func(yield func(ldap.Message, error) bool) {
			yield(ldap.Message{Op: &ldap.DelResponse{}}, nil)
		},
	}
	for name, responses := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client := &ldap.Client{Transport: ldap.RoundTripperFunc(func(context.Context, ldap.Request, ...ldap.Control) iter.Seq2[ldap.Message, error] {
				return responses
			})}
			if err := client.Add(t.Context(), &ldap.AddRequest{}); err == nil {
				t.Error("Add() error = nil, want non-nil")
			}
			if _, err := client.Search(t.Context(), &ldap.SearchRequest{}).Collect(); err == nil {
				t.Error("Search() error = nil, want non-nil")
			}
		})
	}
}

func TestClient_Do(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleExtended("1.2.3.4.55", func(ctx context.Context, _ *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		if _, ok, err := ldap.LookupControl[control.ManageDsaIT](ldap.RequestControls(ctx)); err != nil || !ok {
			return nil, ldap.Errorf(ldap.ResultProtocolError, "missing control")
		}
		if err := ldap.WriteIntermediate(ctx, &ldap.IntermediateResponse{
			Name:  "1.2.3.4.56",
			Value: []byte("part-1"),
		}); err != nil {
			return nil, err
		}
		ldap.AddResponseControl(ctx, ldap.Control{Type: "1.2.3.4.57"})
		return &ldap.ExtendedResponse{Name: "1.2.3.4.55", Value: []byte("done")}, nil
	}, ldap.SupportedControls(control.OIDManageDsaIT))

	ln := startServer(t, &ldap.Server{Handler: mux})
	client := &ldap.Client{Transport: dialClientSession(t, ln)}

	var respCtrls []ldap.Control
	var kinds []string
	for msg, err := range client.Do(t.Context(),
		&ldap.ExtendedRequest{Name: "1.2.3.4.55"},
		ldap.WithControls(control.ManageDsaIT{Critical: true}),
		ldap.ResponseControls(&respCtrls),
	) {
		if err != nil {
			t.Fatalf("Do() error = %v", err)
		}
		switch op := msg.Op.(type) {
		case *ldap.IntermediateResponse:
			kinds = append(kinds, "inter:"+string(op.Value))
		case *ldap.ExtendedResponse:
			kinds = append(kinds, "ext:"+string(op.Value))
		default:
			t.Fatalf("unexpected message %T", op)
		}
	}
	if want := []string{"inter:part-1", "ext:done"}; !slices.Equal(kinds, want) {
		t.Fatalf("Do() sequence = %v, want %v", kinds, want)
	}
	if len(respCtrls) != 1 || respCtrls[0].Type != "1.2.3.4.57" {
		t.Fatalf("ResponseControls = %+v, want [1.2.3.4.57]", respCtrls)
	}
}
