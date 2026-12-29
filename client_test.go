package ldap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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

// succeed is an [ldap.HandlerFunc] that sends [ldap.ResultSuccess] for each
// request.
func succeed(_ context.Context, w ldap.ResponseWriter, msg ldap.Message) {
	_ = ldap.WriteResult(w, msg.Op, ldap.Result{Code: ldap.ResultSuccess})
}

func TestTransport_LazyDialAndReuse(t *testing.T) {
	t.Parallel()

	var got []string
	ln := startServer(t, &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			got = append(got, fmt.Sprintf("%T", msg.Op))
			succeed(ctx, w, msg)
		}),
	})

	var dials int
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials++
				return ln.DialContext(ctx, network, addr)
			},
		},
		OnConnect: func(ctx context.Context, s *ldap.ClientSession) error {
			return s.SimpleBind(ctx, "cn=app", []byte("secret"))
		},
	}
	defer tr.Close()

	_ = tr.RoundTrip(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
	if dials != 0 {
		t.Fatalf("dials before iteration = %d, want 0", dials)
	}

	client := &ldap.Client{Transport: tr}
	for range 2 {
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del() error = %v", err)
		}
	}
	if dials != 1 {
		t.Errorf("dials = %d, want 1", dials)
	}
	if want := []string{"*ldap.BindRequest", "*ldap.DelRequest", "*ldap.DelRequest"}; !slices.Equal(got, want) {
		t.Errorf("requests = %v, want %v", got, want)
	}
}

func TestTransport_OnConnectFailure(t *testing.T) {
	t.Parallel()

	ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

	wantErr := errors.New("auth failed")
	var conns []*closeTrackingConn
	tr := &ldap.Transport{
		URL: "ldap://example.com",
		Dialer: &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := ln.DialContext(ctx, network, addr)
				conns = append(conns, &closeTrackingConn{Conn: nc})
				return conns[len(conns)-1], err
			},
		},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			if len(conns) == 1 {
				return wantErr
			}
			return nil
		},
	}
	defer tr.Close()
	client := &ldap.Client{Transport: tr}

	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); !errors.Is(err, wantErr) {
		t.Fatalf("first Del() error = %v, want %v", err, wantErr)
	}
	if !conns[0].closed.Load() {
		t.Error("connection was not closed after OnConnect error")
	}
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("second Del() error = %v", err)
	}
	if len(conns) != 2 {
		t.Errorf("dials = %d, want 2", len(conns))
	}
}

func TestTransport_RejectedRequests(t *testing.T) {
	t.Parallel()

	tests := map[string]ldap.Request{
		"Bind":     &ldap.BindRequest{Version: 3},
		"Unbind":   &ldap.UnbindRequest{},
		"Abandon":  &ldap.AbandonRequest{MessageID: 1},
		"StartTLS": &ldap.ExtendedRequest{Name: ldap.OIDStartTLS},
		"Cancel":   &ldap.ExtendedRequest{Name: ldap.OIDCancel},
	}
	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						t.Error("DialContext was called")
						return nil, errors.New("unexpected dial")
					},
				},
			}
			defer tr.Close()

			var gotErr error
			for _, err := range tr.RoundTrip(t.Context(), req) {
				gotErr = err
			}
			if gotErr == nil {
				t.Errorf("RoundTrip(%T) error = nil, want non-nil", req)
			}
		})
	}
}

func TestTransport_ReconnectAfterDisconnect(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32
	ln := startServer(t, &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
			if requests.Add(1) == 1 {
				_ = ldap.SessionFromContext(ctx).Close()
				return
			}
			succeed(ctx, w, msg)
		}),
	})

	var connects int
	tr := &ldap.Transport{
		URL:    "ldap://example.com",
		Dialer: &ldap.Dialer{DialContext: ln.DialContext},
		OnConnect: func(context.Context, *ldap.ClientSession) error {
			connects++
			return nil
		},
	}
	defer tr.Close()
	client := &ldap.Client{Transport: tr}

	// The server can already have processed the request, so the transport must
	// not send it again.
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err == nil {
		t.Fatal("first Del() error = nil, want non-nil")
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("second Del() error = %v", err)
	}
	if connects != 2 {
		t.Errorf("OnConnect calls = %d, want 2", connects)
	}
}

func TestTransport_SharedDial(t *testing.T) {
	t.Parallel()

	t.Run("Concurrent", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

			release := make(chan struct{})
			var dials atomic.Int32
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dials.Add(1)
						<-release
						return ln.DialContext(ctx, network, addr)
					},
				},
			}
			defer tr.Close()
			client := &ldap.Client{Transport: tr}

			// A caller that gives up must not cancel the dial for the others.
			ctx, cancel := context.WithCancel(t.Context())
			canceled := make(chan error, 1)
			go func() { canceled <- client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()

			var wg sync.WaitGroup
			for range 5 {
				wg.Go(func() {
					if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
						t.Errorf("Del() error = %v", err)
					}
				})
			}
			synctest.Wait()

			cancel()
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Errorf("canceled Del() error = %v, want context.Canceled", err)
			}
			close(release)
			wg.Wait()
			if got := dials.Load(); got != 1 {
				t.Errorf("dials = %d, want 1", got)
			}
		})
	})

	t.Run("AllCallersCanceled", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

			type traceKey struct{}
			firstCanceled := make(chan struct{})
			releaseFirst := make(chan struct{})
			defer close(releaseFirst)
			var dials atomic.Int32
			var gotTrace any
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						if dials.Add(1) == 1 {
							<-ctx.Done()
							close(firstCanceled)
							<-releaseFirst
							return nil, ctx.Err()
						}
						gotTrace = ctx.Value(traceKey{})
						return ln.DialContext(ctx, network, addr)
					},
				},
			}
			defer tr.Close()
			client := &ldap.Client{Transport: tr}

			ctx, cancel := context.WithCancel(t.Context())
			canceled := make(chan error, 1)
			go func() { canceled <- client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()
			cancel()
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled Del() error = %v, want context.Canceled", err)
			}
			<-firstCanceled

			// The canceled dial has not returned yet. A new caller must not join it.
			ctx = context.WithValue(t.Context(), traceKey{}, "trace")
			if err := client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Fatalf("Del() error = %v", err)
			}
			if gotTrace != "trace" {
				t.Errorf("DialContext context value = %v, want trace", gotTrace)
			}
		})
	})
}

func TestTransport_IdleTimeout(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		timeout   time.Duration
		idle      time.Duration
		wantDials int
	}{
		"BeforeTimeout":    {timeout: 5 * time.Second, idle: 4 * time.Second, wantDials: 1},
		"AfterTimeout":     {timeout: 5 * time.Second, idle: 6 * time.Second, wantDials: 2},
		"ZeroUsesDefault":  {timeout: 0, idle: 24 * time.Hour, wantDials: 2},
		"NegativeDisables": {timeout: -1, idle: 24 * time.Hour, wantDials: 1},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

				var dials int
				tr := &ldap.Transport{
					URL: "ldap://example.com",
					Dialer: &ldap.Dialer{
						DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
							dials++
							return ln.DialContext(ctx, network, addr)
						},
					},
					IdleTimeout: tc.timeout,
				}
				defer tr.Close()
				client := &ldap.Client{Transport: tr}

				if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
					t.Fatalf("first Del() error = %v", err)
				}
				time.Sleep(tc.idle)
				synctest.Wait()
				if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
					t.Fatalf("second Del() error = %v", err)
				}
				if dials != tc.wantDials {
					t.Errorf("dials = %d, want %d", dials, tc.wantDials)
				}
			})
		})
	}

	t.Run("InFlightRequest", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var mux ldap.ServeMux
			mux.HandleDel(func(context.Context, *ldap.DelRequest) error {
				time.Sleep(10 * time.Second)
				return nil
			})
			ln := startServer(t, &ldap.Server{Handler: &mux})
			tr := &ldap.Transport{
				URL:         "ldap://example.com",
				Dialer:      &ldap.Dialer{DialContext: ln.DialContext},
				IdleTimeout: 5 * time.Second,
			}
			defer tr.Close()

			if err := (&ldap.Client{Transport: tr}).Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Errorf("Del() error = %v", err)
			}
		})
	})
	t.Run("ShortTimeoutDuringDialHandoff", func(t *testing.T) {
		t.Parallel()
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
		tr := &ldap.Transport{
			URL:         "ldap://example.com",
			Dialer:      &ldap.Dialer{DialContext: ln.DialContext},
			IdleTimeout: time.Nanosecond,
		}
		defer tr.Close()

		client := &ldap.Client{Transport: tr}
		for range 10 {
			if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
				t.Fatalf("Del() error = %v", err)
			}
		}
	})
}

func TestTransport_Close(t *testing.T) {
	t.Parallel()

	t.Run("ManagedSession", func(t *testing.T) {
		t.Parallel()
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})

		var conn *closeTrackingConn
		tr := &ldap.Transport{
			URL: "ldap://example.com",
			Dialer: &ldap.Dialer{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					nc, err := ln.DialContext(ctx, network, addr)
					conn = &closeTrackingConn{Conn: nc}
					return conn, err
				},
			},
		}
		client := &ldap.Client{Transport: tr}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del() error = %v", err)
		}

		if err := tr.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if err := tr.Close(); err != nil {
			t.Errorf("second Close() error = %v", err)
		}
		if !conn.closed.Load() {
			t.Error("managed connection was not closed")
		}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); !errors.Is(err, ldap.ErrTransportClosed) {
			t.Errorf("Del() after Close error = %v, want ErrTransportClosed", err)
		}
	})

	t.Run("InFlightDial", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			tr := &ldap.Transport{
				URL: "ldap://example.com",
				Dialer: &ldap.Dialer{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						<-ctx.Done()
						return nil, ctx.Err()
					},
				},
			}
			done := make(chan error, 1)
			go func() {
				done <- (&ldap.Client{Transport: tr}).Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
			}()
			synctest.Wait()

			if err := tr.Close(); err != nil {
				t.Fatalf("Close() error = %v", err)
			}
			if err := <-done; !errors.Is(err, ldap.ErrTransportClosed) {
				t.Errorf("Del() error = %v, want ErrTransportClosed", err)
			}
		})
	})
}

func TestDialer_URLParsing(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)

		cases := map[string]struct {
			rawURL      string
			wantNetwork string
			wantAddr    string
			wantTLS     bool
			wantSNI     string
		}{
			"ldap default port": {
				rawURL:      "ldap://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldap trailing slash": {
				rawURL:      "ldap://ldap.example.com/",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldap explicit port": {
				rawURL:      "ldap://ldap.example.com:1389",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:1389",
			},
			"ldap ipv6 default port": {
				rawURL:      "ldap://[::1]",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:389",
			},
			"ldap ipv6 explicit port": {
				rawURL:      "ldap://[::1]:1389",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:1389",
			},
			"ldap uppercase scheme": {
				rawURL:      "LDAP://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:389",
			},
			"ldaps default port": {
				rawURL:      "ldaps://ldap.example.com",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:636",
				wantTLS:     true,
				wantSNI:     "ldap.example.com",
			},
			"ldaps explicit port": {
				rawURL:      "ldaps://ldap.example.com:1636",
				wantNetwork: "tcp",
				wantAddr:    "ldap.example.com:1636",
				wantTLS:     true,
				wantSNI:     "ldap.example.com",
			},
			"ldaps ipv6": {
				rawURL:      "ldaps://[::1]",
				wantNetwork: "tcp",
				wantAddr:    "[::1]:636",
				wantTLS:     true,
			},
			"ldapi triple slash": {
				rawURL:      "ldapi:///var/run/slapd/ldapi",
				wantNetwork: "unix",
				wantAddr:    "/var/run/slapd/ldapi",
			},
			"ldapi percent encoded": {
				rawURL:      "ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi",
				wantNetwork: "unix",
				wantAddr:    "/var/run/slapd/ldapi",
			},
			"ldapi uppercase scheme": {
				rawURL:      "LDAPI:///tmp/ldap.sock",
				wantNetwork: "unix",
				wantAddr:    "/tmp/ldap.sock",
			},
		}

		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				var gotSNI string
				srv := &ldap.Server{
					TLSConfig: &tls.Config{
						GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
							gotSNI = hello.ServerName
							return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
						},
					},
				}
				ln := newPipeListener()
				if tc.wantTLS {
					serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })
				} else {
					serveBackground(t, srv, func() { _ = srv.Serve(ln) })
				}

				var gotNetwork, gotAddr string
				tlsCfg := &tls.Config{InsecureSkipVerify: true}
				d := &ldap.Dialer{
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						gotNetwork, gotAddr = network, addr
						return ln.DialContext(ctx, network, addr)
					},
					TLSConfig: tlsCfg,
				}
				sess, err := d.Dial(t.Context(), tc.rawURL)
				if err != nil {
					t.Fatalf("Dial(%q) error = %v", tc.rawURL, err)
				}
				defer sess.Close()

				if gotNetwork != tc.wantNetwork || gotAddr != tc.wantAddr {
					t.Errorf("DialContext(%q, %q), want (%q, %q)", gotNetwork, gotAddr, tc.wantNetwork, tc.wantAddr)
				}
				_, hasTLS := sess.TLSConnectionState()
				if hasTLS != tc.wantTLS {
					t.Errorf("TLSConnectionState() ok = %t, want %t", hasTLS, tc.wantTLS)
				}
				if gotSNI != tc.wantSNI {
					t.Errorf("TLS ServerName = %q, want %q", gotSNI, tc.wantSNI)
				}
				if tlsCfg.ServerName != "" {
					t.Errorf("caller TLSConfig.ServerName mutated to %q", tlsCfg.ServerName)
				}
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		cases := map[string]string{
			"empty":               "",
			"missing scheme":      "ldap.example.com:389",
			"unsupported scheme":  "http://ldap.example.com",
			"missing host":        "ldap://",
			"non-empty path":      "ldap://ldap.example.com/dc=example,dc=com",
			"query":               "ldap://ldap.example.com?cn",
			"empty query":         "ldap://ldap.example.com?",
			"fragment":            "ldap://ldap.example.com#frag",
			"userinfo":            "ldap://user@ldap.example.com",
			"invalid port":        "ldap://ldap.example.com:abc",
			"ldapi empty":         "ldapi://",
			"ldapi query":         "ldapi:///tmp/s?q=1",
			"ldapi fragment":      "ldapi:///tmp/s#f",
			"ldapi host":          "ldapi://localhost",
			"ldapi host and path": "ldapi://localhost/tmp/s",
			"ldapi bad escape":    "ldapi://%ZZ",
		}

		for name, rawURL := range cases {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				d := &ldap.Dialer{
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						t.Error("DialContext was called")
						return nil, errors.New("unexpected dial")
					},
				}
				if _, err := d.Dial(t.Context(), rawURL); err == nil {
					t.Errorf("Dial(%q) error = nil, want non-nil", rawURL)
				}
			})
		}
	})
}

func TestDialer_StartTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)

	t.Run("Upgrades", func(t *testing.T) {
		t.Parallel()
		var gotSNI string
		ln := startServer(t, &ldap.Server{
			TLSConfig: &tls.Config{
				GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
					gotSNI = hello.ServerName
					return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
				},
			},
		})
		d := &ldap.Dialer{
			DialContext: ln.DialContext,
			StartTLS:    true,
			TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		}
		sess, err := d.Dial(t.Context(), "ldap://dir.example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()

		if _, ok := sess.TLSConnectionState(); !ok {
			t.Error("TLSConnectionState() ok = false, want true")
		}
		if gotSNI != "dir.example.com" {
			t.Errorf("TLS ServerName = %q, want dir.example.com", gotSNI)
		}
	})

	t.Run("RefusedByServer", func(t *testing.T) {
		t.Parallel()
		// The server has no TLSConfig.
		ln := startServer(t, &ldap.Server{})

		var conn *closeTrackingConn
		d := &ldap.Dialer{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				nc, err := ln.DialContext(ctx, network, addr)
				conn = &closeTrackingConn{Conn: nc}
				return conn, err
			},
			StartTLS:  true,
			TLSConfig: &tls.Config{InsecureSkipVerify: true},
		}
		if _, err := d.Dial(t.Context(), "ldap://dir.example.com"); err == nil {
			t.Fatal("Dial() error = nil, want non-nil")
		}
		if !conn.closed.Load() {
			t.Error("connection was not closed after StartTLS failure")
		}
	})

	t.Run("SkippedWithImplicitTLS", func(t *testing.T) {
		t.Parallel()
		srv := &ldap.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
		ln := newPipeListener()
		serveBackground(t, srv, func() { _ = srv.ServeTLS(ln, "", "") })

		d := &ldap.Dialer{
			DialContext: ln.DialContext,
			StartTLS:    true,
			TLSConfig:   &tls.Config{InsecureSkipVerify: true},
		}
		// The server rejects StartTLS on a TLS connection, so Dial fails if it
		// sends the request.
		sess, err := d.Dial(t.Context(), "ldaps://dir.example.com")
		if err != nil {
			t.Fatalf("Dial() error = %v", err)
		}
		defer sess.Close()
	})
}

func TestDialer_SessionConfig(t *testing.T) {
	t.Parallel()

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	notified := make(chan ldap.OID, 1)
	d := &ldap.Dialer{
		DialContext:    func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
		MaxMessageSize: 32,
		OnNotification: func(resp *ldap.ExtendedResponse, _ []ldap.Control) { notified <- resp.Name },
	}
	sess, err := d.Dial(t.Context(), "ldap://example.com")
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	defer sess.Close()

	srv := ldap.NewConn(serverConn)
	mustWrite(t, srv, ldap.Message{Op: &ldap.ExtendedResponse{Name: "1.2.3.4.5"}})
	if got := <-notified; got != "1.2.3.4.5" {
		t.Errorf("OnNotification name = %q, want 1.2.3.4.5", got)
	}

	// The client closes the connection when it reads the message header, so
	// WriteMessage can fail.
	_ = srv.WriteMessage(ldap.Message{Op: &ldap.ExtendedResponse{Value: make([]byte, 64)}})
	<-sess.Context().Done()
	if cause := context.Cause(sess.Context()); !errors.Is(cause, ldap.ErrMessageTooLarge) {
		t.Errorf("context.Cause() = %v, want ErrMessageTooLarge", cause)
	}
}

func TestDial(t *testing.T) {
	t.Parallel()

	if _, err := ldap.Dial(t.Context(), "http://example.com"); err == nil {
		t.Error("Dial(http) error = nil, want non-nil")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ldap.Dial(ctx, "ldap://example.com"); !errors.Is(err, context.Canceled) {
		t.Errorf("Dial(canceled) error = %v, want context.Canceled", err)
	}
}

func dialClientSession(t *testing.T, ln *pipeListener) *ldap.ClientSession {
	t.Helper()
	sess, err := ldap.NewClientSession(t.Context(), ln.dial(t), nil)
	if err != nil {
		t.Fatalf("NewClientSession() error = %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

// dialStalledTLS returns a session with a TLS peer that stops reading after the
// handshake.
func dialStalledTLS(t *testing.T, cert tls.Certificate) *ldap.ClientSession {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() { _ = serverConn.Close() })

	handshakeDone := make(chan error, 1)
	go func() {
		srv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
		handshakeDone <- srv.HandshakeContext(t.Context())
	}()
	sess, err := ldap.NewClientSession(t.Context(), tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true}), nil)
	if err != nil {
		t.Fatalf("NewClientSession() error = %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	if err := <-handshakeDone; err != nil {
		t.Fatalf("server HandshakeContext() error = %v", err)
	}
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

		nc := ln.dial(t)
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
	for i := range n {
		wg.Go(func() {
			val, want := "match", true
			if i%2 == 1 {
				val, want = "other", false
			}
			got, err := client.Compare(t.Context(), &ldap.CompareRequest{
				Entry: "match",
				AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte(val)},
			})
			if err != nil || got != want {
				t.Errorf("Compare(%s) = (%t, %v), want (%t, nil)", val, got, err, want)
			}
		})
	}
	wg.Wait()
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
			mux.HandleDel(func(_ context.Context, req *ldap.DelRequest) error {
				if req.Entry == "slow" {
					record("op1-start")
					close(opStarted)
					<-releaseOp
					record("op1-end")
				} else {
					record("op2")
				}
				return nil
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
			go func() { op1Done <- client.Del(t.Context(), &ldap.DelRequest{Entry: "slow"}) }()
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
			go func() { op2Done <- client.Del(t.Context(), &ldap.DelRequest{Entry: "fast"}) }()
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
		var serverTLS bool
		ln := startServer(t, &ldap.Server{
			Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, msg ldap.Message) {
				_, serverTLS = ldap.SessionFromContext(ctx).TLSConnectionState()
				succeed(ctx, w, msg)
			}),
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=test"}); err != nil || serverTLS {
			t.Fatalf("Del before StartTLS: error = %v, server TLS = %t, want nil, false", err, serverTLS)
		}
		if err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true}); err != nil {
			t.Fatalf("StartTLS() error = %v", err)
		}
		if cs, ok := sess.TLSConnectionState(); !ok || !cs.HandshakeComplete {
			t.Fatalf("TLSConnectionState() = (%+v, %v), want active", cs, ok)
		}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=test"}); err != nil || !serverTLS {
			t.Fatalf("Del after StartTLS: error = %v, server TLS = %t, want nil, true", err, serverTLS)
		}

		// Duplicate StartTLS must fail cleanly while keeping session usable.
		if err := sess.StartTLS(t.Context(), &tls.Config{InsecureSkipVerify: true}); err == nil {
			t.Fatal("second StartTLS() error = nil, want error")
		}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=test"}); err != nil {
			t.Fatalf("Del after duplicate StartTLS error = %v", err)
		}
	})

	t.Run("server refusal leaves cleartext session open", func(t *testing.T) {
		t.Parallel()
		// Server with no TLSConfig rejects StartTLS with ResultProtocolError.
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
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
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=test"}); err != nil {
			t.Fatalf("Del after StartTLS refusal error = %v", err)
		}
	})

	t.Run("handshake failure closes session", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		ln := startServer(t, &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			ErrorLog:  slog.New(slog.DiscardHandler),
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
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		for _, cfg := range []*tls.Config{nil, {}} {
			if err := sess.StartTLS(t.Context(), cfg); err == nil {
				t.Fatalf("StartTLS(%+v) error = nil, want error", cfg)
			}
		}

		// Session remains open and usable.
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=test"}); err != nil {
			t.Fatalf("Del after invalid StartTLS config error = %v", err)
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
		abandoned := make(chan error, 1)

		mux := &ldap.ServeMux{}
		mux.HandleDel(func(ctx context.Context, req *ldap.DelRequest) error {
			if req.Entry == "block" {
				close(started)
				<-ctx.Done()
				abandoned <- context.Cause(ctx)
				return ctx.Err()
			}
			return nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		ctx, cancel := context.WithCancel(t.Context())
		errCh := make(chan error, 1)
		go func() { errCh <- client.Del(ctx, &ldap.DelRequest{Entry: "block"}) }()
		<-started
		cancel()

		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled Del error = %v, want context.Canceled", err)
		}
		if cause := <-abandoned; !errors.Is(cause, ldap.ErrRequestAbandoned) {
			t.Errorf("request context cause = %v, want ErrRequestAbandoned", cause)
		}

		// Session remains usable.
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "ok"}); err != nil {
			t.Fatalf("subsequent Del error = %v", err)
		}
	})

	t.Run("early break abandons streaming search", func(t *testing.T) {
		t.Parallel()
		abandoned := make(chan error, 1)
		mux := &ldap.ServeMux{}
		mux.HandleSearch(func(ctx context.Context, w ldap.SearchWriter, _ *ldap.SearchRequest) error {
			if err := w.WriteEntry(&ldap.SearchResultEntry{ObjectName: "cn=1"}); err != nil {
				return err
			}
			<-ctx.Done()
			abandoned <- context.Cause(ctx)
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
		if cause := <-abandoned; !errors.Is(cause, ldap.ErrRequestAbandoned) {
			t.Errorf("request context cause = %v, want ErrRequestAbandoned", cause)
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
	mux.HandleDel(func(context.Context, *ldap.DelRequest) error { return nil })

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	// Start the session with one operation, then close.
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("Del() error = %v", err)
	}

	if err := sess.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	<-unbindSeen

	err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
	if !errors.Is(err, ldap.ErrSessionClosed) {
		t.Fatalf("Del after Close error = %v, want ErrSessionClosed", err)
	}
}

func TestClientSession_UnsolicitedNotifications(t *testing.T) {
	t.Parallel()

	t.Run("Notice of Disconnection fails pending op and sets Context cause", func(t *testing.T) {
		t.Parallel()
		mux := &ldap.ServeMux{}
		mux.HandleDel(func(ctx context.Context, _ *ldap.DelRequest) error {
			_ = ldap.SessionFromContext(ctx).Disconnect(ldap.ResultUnavailable, "server shutting down")
			return nil
		})

		logger := slog.New(slog.DiscardHandler)
		ln := startServer(t, &ldap.Server{Handler: mux, ErrorLog: logger})
		sess := dialClientSession(t, ln)
		client := &ldap.Client{Transport: sess}

		err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"})
		ldapErr, ok := errors.AsType[*ldap.Error](err)
		if !ok || ldapErr.Code != ldap.ResultUnavailable || ldapErr.DiagnosticMessage != "server shutting down" {
			t.Fatalf("Del() error = %v, want ResultUnavailable(server shutting down)", err)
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
		mux.HandleDel(func(ctx context.Context, _ *ldap.DelRequest) error {
			_ = ldap.SessionFromContext(ctx).Notify(
				&ldap.ExtendedResponse{
					Code:  ldap.ResultSuccess,
					Name:  "1.2.3.4.5",
					Value: []byte("hello"),
				},
				ldap.Control{Type: "1.2.3.4.6"},
			)
			return nil
		})

		ln := startServer(t, &ldap.Server{Handler: mux})
		nc := ln.dial(t)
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
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del error = %v", err)
		}

		if resp := <-notifyCh; resp.Name != "1.2.3.4.5" || string(resp.Value) != "hello" {
			t.Fatalf("notification = %+v, want OID 1.2.3.4.5 value hello", resp)
		}
		if ctrls := <-ctrlCh; len(ctrls) != 1 || ctrls[0].Type != "1.2.3.4.6" {
			t.Fatalf("notification controls = %+v, want [1.2.3.4.6]", ctrls)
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
	nc := ln.dial(t)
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

	ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
	sess := dialClientSession(t, ln)
	client := &ldap.Client{Transport: sess}

	// SearchRequest with nil Filter fails BER encoding.
	_, err := client.Search(t.Context(), &ldap.SearchRequest{}).Collect()
	if _, ok := errors.AsType[*ldap.EncodeError](err); !ok {
		t.Fatalf("Search(nil filter) error = %v, want *EncodeError", err)
	}

	// Session must remain usable after an EncodeError.
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("Del after EncodeError error = %v", err)
	}
}

func TestClientSession_RoundTripSpecialRequests(t *testing.T) {
	t.Parallel()

	t.Run("AbandonRequest yields nothing and keeps session open", func(t *testing.T) {
		t.Parallel()
		ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
		sess := dialClientSession(t, ln)

		for msg, err := range sess.RoundTrip(t.Context(), &ldap.AbandonRequest{MessageID: 999}) {
			t.Fatalf("RoundTrip(Abandon) yielded (%+v, %v), want nothing", msg, err)
		}

		client := &ldap.Client{Transport: sess}
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
			t.Fatalf("Del after Abandon error = %v", err)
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
		<-unbindSeen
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
				allDelsRead := make(chan struct{})
				wireErr := make(chan error, 1)
				go func() {
					defer serverConn.Close()
					dels := 0
					abandons := 0
					for {
						msg, err := srv.ReadMessage()
						if err != nil {
							wireErr <- nil
							return
						}
						switch op := msg.Op.(type) {
						case *ldap.DelRequest:
							dels++
							if dels == n {
								close(allDelsRead)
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
						_ = client.Del(opCtx, &ldap.DelRequest{Entry: "cn=a"})
					})
				}
				<-allDelsRead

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
			go func() { err1Ch <- client.Del(ctx1, &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()

			// Second call with short timeout waiting on writeSem must fail with DeadlineExceeded.
			ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel2()
			err2 := client.Del(ctx2, &ldap.DelRequest{Entry: "cn=b"})
			if !errors.Is(err2, context.DeadlineExceeded) {
				t.Fatalf("second Del error = %v, want context.DeadlineExceeded", err2)
			}

			// Canceling first call interrupts the blocked write promptly.
			cancel1()
			if err1 := <-err1Ch; !errors.Is(err1, context.Canceled) {
				t.Fatalf("first Del error = %v, want context.Canceled", err1)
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
			err = client.Del(ctx, &ldap.DelRequest{Entry: "cn=a"})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Del error = %v, want context.DeadlineExceeded", err)
			}
		})
	})

	t.Run("TLS blocked write cancellation does not wait for close_notify", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		synctest.Test(t, func(t *testing.T) {
			sess := dialStalledTLS(t, cert)

			// Server stops reading after handshake; blocked write must cancel
			// promptly without waiting 5s for TLS close_notify.
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			err := (&ldap.Client{Transport: sess}).Del(ctx, &ldap.DelRequest{Entry: "cn=a"})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Del error = %v, want context.DeadlineExceeded", err)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Errorf("Del took %v, want < 1s (blocked on TLS close_notify)", elapsed)
			}
		})
	})

	t.Run("TLS Close on stalled peer does not wait for close_notify", func(t *testing.T) {
		t.Parallel()
		cert := mustSelfSignedCert(t)
		synctest.Test(t, func(t *testing.T) {
			sess := dialStalledTLS(t, cert)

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
			sess := dialStalledTLS(t, cert)

			writeDone := make(chan error, 1)
			go func() { writeDone <- (&ldap.Client{Transport: sess}).Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}) }()
			synctest.Wait()

			start := time.Now()
			if err := sess.Close(); err != nil {
				t.Fatalf("Close() error = %v, want nil", err)
			}
			if elapsed := time.Since(start); elapsed >= time.Second {
				t.Errorf("Close() took %v, want < 1s", elapsed)
			}
			if err := <-writeDone; err == nil {
				t.Fatal("blocked Del() error = nil, want error after Close()")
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
				// Read the first request, then stop reading so the second write blocks.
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
			go func() { op1ErrCh <- client.Del(context.Background(), &ldap.DelRequest{Entry: "cn=first"}) }()
			<-firstRead

			// Second op has a short timeout and blocks mid-write on the stalled pipe.
			ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel2()
			err2 := client.Del(ctx2, &ldap.DelRequest{Entry: "cn=second"})
			if !errors.Is(err2, context.DeadlineExceeded) {
				t.Fatalf("second Del error = %v, want context.DeadlineExceeded", err2)
			}

			// First op (whose own context is still active) must fail, but NOT with a context error.
			err1 := <-op1ErrCh
			if err1 == nil {
				t.Fatal("first Del error = nil, want non-nil")
			}
			if errors.Is(err1, context.DeadlineExceeded) || errors.Is(err1, context.Canceled) {
				t.Fatalf("first Del error = %v, must not match context error of unrelated op", err1)
			}
		})
	})
}

func TestClientSession_CancelStopsQueuedSearch(t *testing.T) {
	t.Parallel()

	abandoned := make(chan error, 1)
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
		abandoned <- context.Cause(ctx)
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
	if cause := <-abandoned; !errors.Is(cause, ldap.ErrRequestAbandoned) {
		t.Errorf("request context cause = %v, want ErrRequestAbandoned", cause)
	}
}

func TestClientSession_CanceledBeforeWriteKeepsSessionOpen(t *testing.T) {
	t.Parallel()

	ln := startServer(t, &ldap.Server{Handler: ldap.HandlerFunc(succeed)})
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
	if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=a"}); err != nil {
		t.Fatalf("Del after canceled ops error = %v", err)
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

	<-sess.Context().Done()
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
