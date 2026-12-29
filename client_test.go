package ldap_test

import (
	"context"
	"errors"
	"iter"
	"slices"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/control"
	"codello.dev/ldap/ext"
	"codello.dev/ldap/filter"
)

func TestClient_Operations(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleBind(func(ctx context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
		dn, err := ldap.ParseDN(req.Name)
		if err != nil {
			return nil, ldap.Errorf(ldap.ResultInvalidDNSyntax, "bad dn")
		}
		ldap.SessionFromContext(ctx).SetAuthzID(ldap.DNAuthzID(dn))
		return &ldap.BindResponse{}, nil
	})
	mux.HandleCompare(func(_ context.Context, req *ldap.CompareRequest) (bool, error) {
		switch req.Entry {
		case "cn=missing":
			return false, ldap.Errorf(ldap.ResultNoSuchObject, "not found")
		default:
			return string(req.AVA.Value) == "yes", nil
		}
	})
	mux.HandleAdd(func(_ context.Context, req *ldap.AddRequest) error {
		if req.Entry == "cn=exists" {
			return ldap.Errorf(ldap.ResultEntryAlreadyExists, "duplicate")
		}
		return nil
	})
	mux.HandleModify(func(_ context.Context, req *ldap.ModifyRequest) error {
		if req.Object == "cn=missing" {
			return ldap.Errorf(ldap.ResultNoSuchObject, "missing")
		}
		return nil
	})
	mux.HandleDel(func(_ context.Context, req *ldap.DelRequest) error {
		if req.Entry == "cn=nonleaf" {
			return ldap.Errorf(ldap.ResultNotAllowedOnNonLeaf, "has children")
		}
		return nil
	})
	mux.HandleModifyDN(func(_ context.Context, req *ldap.ModifyDNRequest) error {
		if req.Entry == "cn=bad" {
			return ldap.Errorf(ldap.ResultNamingViolation, "bad rdn")
		}
		return nil
	})
	mux.HandleExtended(ext.OIDWhoAmI, ext.WhoAmI)
	mux.HandleExtended(ext.OIDPasswordModify, func(_ context.Context, req *ext.PasswordModifyRequest) (*ext.PasswordModifyResponse, error) {
		if string(req.UserIdentity) == "deny" {
			return nil, ldap.Errorf(ldap.ResultInsufficientAccessRights, "denied")
		}
		return &ext.PasswordModifyResponse{GeneratedPassword: []byte("gen-pw")}, nil
	})
	mux.HandleExtended("1.2.3.4.99", func(_ context.Context, req *ldap.ExtendedRequest) (*ldap.ExtendedResponse, error) {
		if string(req.Value) == "fail" {
			return &ldap.ExtendedResponse{
				Code:  ldap.ResultOperationsError,
				Name:  req.Name,
				Value: []byte("detail"),
			}, nil
		}
		return &ldap.ExtendedResponse{
			Name:  req.Name,
			Value: append([]byte("echo:"), req.Value...),
		}, nil
	})

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)
	if err := sess.SimpleBind(t.Context(), "uid=alice,dc=example,dc=com", []byte("pw")); err != nil {
		t.Fatalf("SimpleBind() error = %v", err)
	}
	client := &ldap.Client{Transport: sess}

	t.Run("Compare", func(t *testing.T) {
		t.Parallel()
		if ok, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=a",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("yes")},
		}); err != nil || !ok {
			t.Fatalf("Compare(yes) = (%v, %v), want (true, nil)", ok, err)
		}
		if ok, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=a",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("no")},
		}); err != nil || ok {
			t.Fatalf("Compare(no) = (%v, %v), want (false, nil)", ok, err)
		}
		_, err := client.Compare(t.Context(), &ldap.CompareRequest{
			Entry: "cn=missing",
			AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("yes")},
		})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultNoSuchObject {
			t.Fatalf("Compare(missing) error = %v, want ResultNoSuchObject", err)
		}
	})

	t.Run("Add", func(t *testing.T) {
		t.Parallel()
		if err := client.Add(t.Context(), &ldap.AddRequest{
			Entry:      "cn=new",
			Attributes: []ldap.Attribute{{Type: "cn", Values: [][]byte{[]byte("new")}}},
		}); err != nil {
			t.Fatalf("Add(new) error = %v", err)
		}
		err := client.Add(t.Context(), &ldap.AddRequest{
			Entry:      "cn=exists",
			Attributes: []ldap.Attribute{{Type: "cn", Values: [][]byte{[]byte("exists")}}},
		})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultEntryAlreadyExists {
			t.Fatalf("Add(exists) error = %v, want ResultEntryAlreadyExists", err)
		}
	})

	t.Run("Modify", func(t *testing.T) {
		t.Parallel()
		if err := client.Modify(t.Context(), &ldap.ModifyRequest{
			Object: "cn=ok",
			Changes: []ldap.ModifyChange{{
				Operation:    ldap.ModifyReplace,
				Modification: ldap.PartialAttribute{Type: "cn", Values: [][]byte{[]byte("ok")}},
			}},
		}); err != nil {
			t.Fatalf("Modify(ok) error = %v", err)
		}
		err := client.Modify(t.Context(), &ldap.ModifyRequest{Object: "cn=missing"})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultNoSuchObject {
			t.Fatalf("Modify(missing) error = %v, want ResultNoSuchObject", err)
		}
	})

	t.Run("Del", func(t *testing.T) {
		t.Parallel()
		if err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=leaf"}); err != nil {
			t.Fatalf("Del(leaf) error = %v", err)
		}
		err := client.Del(t.Context(), &ldap.DelRequest{Entry: "cn=nonleaf"})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultNotAllowedOnNonLeaf {
			t.Fatalf("Del(nonleaf) error = %v, want ResultNotAllowedOnNonLeaf", err)
		}
	})

	t.Run("ModifyDN", func(t *testing.T) {
		t.Parallel()
		if err := client.ModifyDN(t.Context(), &ldap.ModifyDNRequest{
			Entry:        "cn=old",
			NewRDN:       "cn=new",
			DeleteOldRDN: true,
		}); err != nil {
			t.Fatalf("ModifyDN(ok) error = %v", err)
		}
		err := client.ModifyDN(t.Context(), &ldap.ModifyDNRequest{
			Entry:  "cn=bad",
			NewRDN: "cn=x",
		})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultNamingViolation {
			t.Fatalf("ModifyDN(bad) error = %v, want ResultNamingViolation", err)
		}
	})

	t.Run("Extended typed and raw", func(t *testing.T) {
		t.Parallel()
		who, err := client.Extended[ext.WhoAmIResponse](t.Context(), &ext.WhoAmIRequest{})
		if err != nil {
			t.Fatalf("Extended(WhoAmI) error = %v", err)
		}
		if who.AuthzID.String() != "dn:uid=alice,dc=example,dc=com" {
			t.Fatalf("WhoAmI = %q, want dn:uid=alice,dc=example,dc=com", who.AuthzID)
		}

		pwResp, err := client.Extended[ext.PasswordModifyResponse](t.Context(), &ext.PasswordModifyRequest{})
		if err != nil {
			t.Fatalf("Extended(PasswordModify) error = %v", err)
		}
		if string(pwResp.GeneratedPassword) != "gen-pw" {
			t.Fatalf("GeneratedPassword = %q, want gen-pw", pwResp.GeneratedPassword)
		}

		_, err = client.Extended[ext.PasswordModifyResponse](t.Context(), &ext.PasswordModifyRequest{
			UserIdentity: []byte("deny"),
		})
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultInsufficientAccessRights {
			t.Fatalf("Extended(PasswordModify deny) error = %v, want ResultInsufficientAccessRights", err)
		}

		rawResp, err := client.Extended[ldap.ExtendedResponse](t.Context(), &ldap.ExtendedRequest{
			Name:  "1.2.3.4.99",
			Value: []byte("ping"),
		})
		if err != nil {
			t.Fatalf("Extended(raw) error = %v", err)
		}
		if rawResp.Name != "1.2.3.4.99" || string(rawResp.Value) != "echo:ping" {
			t.Fatalf("raw ExtendedResponse = %+v, want echo:ping", rawResp)
		}

		// Raw ExtendedResponse preserves non-success code and payload.
		failResp, err := client.Extended[ldap.ExtendedResponse](t.Context(), &ldap.ExtendedRequest{
			Name:  "1.2.3.4.99",
			Value: []byte("fail"),
		})
		if err != nil {
			t.Fatalf("Extended(raw fail) error = %v, want nil", err)
		}
		if failResp.Code != ldap.ResultOperationsError || string(failResp.Value) != "detail" {
			t.Fatalf("raw fail ExtendedResponse = %+v, want OperationsError with detail", failResp)
		}
	})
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

func TestClient_Middleware(t *testing.T) {
	t.Parallel()

	mux := &ldap.ServeMux{}
	mux.HandleCompare(func(ctx context.Context, _ *ldap.CompareRequest) (bool, error) {
		_, ok, err := ldap.LookupControl[control.ManageDsaIT](ldap.RequestControls(ctx))
		return ok, err
	}, ldap.SupportedControls(control.OIDManageDsaIT))

	ln := startServer(t, &ldap.Server{Handler: mux})
	sess := dialClientSession(t, ln)

	var calls int
	withManageDsaIT := ldap.RoundTripperFunc(func(ctx context.Context, req ldap.Request, controls ...ldap.Control) iter.Seq2[ldap.Message, error] {
		calls++
		ctrl, err := (control.ManageDsaIT{Critical: true}).MarshalControl()
		if err != nil {
			return func(yield func(ldap.Message, error) bool) { yield(ldap.Message{}, err) }
		}
		return sess.RoundTrip(ctx, req, append(slices.Clone(controls), ctrl)...)
	})

	client := &ldap.Client{Transport: withManageDsaIT}
	got, err := client.Compare(t.Context(), &ldap.CompareRequest{
		Entry: "cn=a",
		AVA:   ldap.AttributeValueAssertion{Attribute: "cn", Value: []byte("a")},
	})
	if err != nil || !got {
		t.Fatalf("Compare via middleware = (%v, %v), want (true, nil)", got, err)
	}
	if calls != 1 {
		t.Fatalf("middleware calls = %d, want 1", calls)
	}
}

type failingControlMarshaler struct{}

func (failingControlMarshaler) MarshalControl() (ldap.Control, error) {
	return ldap.Control{}, errors.New("marshal failed")
}

func TestClient_ValidationAndProtocolErrors(t *testing.T) {
	t.Parallel()

	t.Run("nil transport and nil requests", func(t *testing.T) {
		t.Parallel()
		noTransport := &ldap.Client{}
		if _, err := noTransport.Compare(t.Context(), &ldap.CompareRequest{}); err == nil {
			t.Error("Compare with nil transport: error = nil")
		}
		if _, err := noTransport.Search(t.Context(), &ldap.SearchRequest{}).Collect(); err == nil {
			t.Error("Search with nil transport: error = nil")
		}

		fakeRT := ldap.RoundTripperFunc(func(_ context.Context, _ ldap.Request, _ ...ldap.Control) iter.Seq2[ldap.Message, error] {
			return func(yield func(ldap.Message, error) bool) {
				yield(ldap.Message{Op: &ldap.AddResponse{}}, nil)
			}
		})
		c := &ldap.Client{Transport: fakeRT}
		if _, err := c.Search(t.Context(), nil).Collect(); err == nil {
			t.Error("Search(nil) error = nil")
		}
		if _, err := c.Compare(t.Context(), nil); err == nil {
			t.Error("Compare(nil) error = nil")
		}
		if err := c.Add(t.Context(), nil); err == nil {
			t.Error("Add(nil) error = nil")
		}
		if err := c.Modify(t.Context(), nil); err == nil {
			t.Error("Modify(nil) error = nil")
		}
		if err := c.Del(t.Context(), nil); err == nil {
			t.Error("Del(nil) error = nil")
		}
		if err := c.ModifyDN(t.Context(), nil); err == nil {
			t.Error("ModifyDN(nil) error = nil")
		}
		if _, err := c.Extended[ldap.ExtendedResponse](t.Context(), nil); err == nil {
			t.Error("Extended(nil) error = nil")
		}
		if err := c.Add(t.Context(), &ldap.AddRequest{}, ldap.WithControls(nil)); err == nil {
			t.Error("Add(nil control) error = nil")
		}
		if err := c.Add(t.Context(), &ldap.AddRequest{}, ldap.WithControls(failingControlMarshaler{})); err == nil {
			t.Error("Add(failing control) error = nil")
		}
	})

	t.Run("unexpected and missing responses", func(t *testing.T) {
		t.Parallel()
		emptyRT := ldap.RoundTripperFunc(func(_ context.Context, _ ldap.Request, _ ...ldap.Control) iter.Seq2[ldap.Message, error] {
			return func(func(ldap.Message, error) bool) {}
		})
		cEmpty := &ldap.Client{Transport: emptyRT}
		if err := cEmpty.Add(t.Context(), &ldap.AddRequest{}); err == nil {
			t.Error("Add on empty stream: error = nil")
		}
		if _, err := cEmpty.Search(t.Context(), &ldap.SearchRequest{}).Collect(); err == nil {
			t.Error("Search on empty stream: error = nil")
		}

		wrongRT := ldap.RoundTripperFunc(func(_ context.Context, _ ldap.Request, _ ...ldap.Control) iter.Seq2[ldap.Message, error] {
			return func(yield func(ldap.Message, error) bool) {
				yield(ldap.Message{Op: &ldap.DelResponse{}}, nil)
			}
		})
		cWrong := &ldap.Client{Transport: wrongRT}
		if err := cWrong.Add(t.Context(), &ldap.AddRequest{}); err == nil {
			t.Error("Add with DelResponse: error = nil")
		}
		if _, err := cWrong.Search(t.Context(), &ldap.SearchRequest{}).Collect(); err == nil {
			t.Error("Search with DelResponse: error = nil")
		}
	})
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

	// Nil request and nil transport yield errors.
	var nilReqErr error
	for _, err := range client.Do(t.Context(), nil) {
		nilReqErr = err
	}
	if nilReqErr == nil {
		t.Error("Do(nil) error = nil, want error")
	}

	var nilTransportErr error
	for _, err := range (&ldap.Client{}).Do(t.Context(), &ldap.DelRequest{Entry: "cn=x"}) {
		nilTransportErr = err
	}
	if nilTransportErr == nil {
		t.Error("Do with nil transport error = nil, want error")
	}
}
