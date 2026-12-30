package ext_test

import (
	"context"
	"errors"
	"math"
	"net"
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/ext"
	"codello.dev/ldap/filter"
)

func TestCancelRequest(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id   ldap.MessageID
		wire []byte
	}{
		"Zero":   {0, []byte{0x30, 0x03, 0x02, 0x01, 0x00}},
		"One":    {1, []byte{0x30, 0x03, 0x02, 0x01, 0x01}},
		"MaxInt": {math.MaxInt32, []byte{0x30, 0x06, 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			val := &ext.CancelRequest{ID: tc.id}
			wire := &ldap.ExtendedRequest{Name: ext.OIDCancel, Value: tc.wire}
			if got, err := val.MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
				t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
			}
			if got, err := wire.Unmarshal[ext.CancelRequest](); err != nil || *got != *val {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", got, err, val)
			}
		})
	}

	t.Run("MarshalOutOfRange", func(t *testing.T) {
		t.Parallel()
		if got, err := (&ext.CancelRequest{ID: math.MaxInt32 + 1}).MarshalExtended(); err == nil {
			t.Errorf("MarshalExtended(MaxInt32+1) = %#v, want error", got)
		}
	})

	t.Run("IndefiniteLength", func(t *testing.T) {
		t.Parallel()
		req := &ldap.ExtendedRequest{
			Name:  ext.OIDCancel,
			Value: []byte{0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00},
		}
		if got, err := req.Unmarshal[ext.CancelRequest](); err != nil || got.ID != 5 {
			t.Errorf("Unmarshal() = (%+v, %v), want ID 5", got, err)
		}
	})

	invalid := map[string]*ldap.ExtendedRequest{
		"WrongOID":      {Name: "1.2.3.4", Value: []byte{0x30, 0x03, 0x02, 0x01, 0x01}},
		"AbsentValue":   {Name: ext.OIDCancel},
		"EmptyValue":    {Name: ext.OIDCancel, Value: []byte{}},
		"EmptySequence": {Name: ext.OIDCancel, Value: []byte{0x30, 0x00}},
		"NegativeID":    {Name: ext.OIDCancel, Value: []byte{0x30, 0x03, 0x02, 0x01, 0xff}},
		"OutOfRangeID":  {Name: ext.OIDCancel, Value: []byte{0x30, 0x07, 0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00}},
		"TrailingBytes": {Name: ext.OIDCancel, Value: []byte{0x30, 0x03, 0x02, 0x01, 0x01, 0x00}},
	}
	for name, req := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := req.Unmarshal[ext.CancelRequest](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}

func TestCancelResponse(t *testing.T) {
	t.Parallel()

	wire := &ldap.ExtendedResponse{Code: ldap.ResultSuccess}
	if got, err := (&ext.CancelResponse{}).MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
		t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
	}
	if _, err := wire.Unmarshal[ext.CancelResponse](); err != nil {
		t.Errorf("Unmarshal() error = %v", err)
	}

	t.Run("ErrorResult", func(t *testing.T) {
		t.Parallel()
		want := ldap.Result{Code: ldap.ResultNoSuchOperation, DiagnosticMessage: "unknown"}
		_, err := (&ldap.ExtendedResponse{Result: want}).Unmarshal[ext.CancelResponse]()
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || !reflect.DeepEqual(ldapErr.Result, want) {
			t.Errorf("Unmarshal() error = %#v, want *ldap.Error with %+v", err, want)
		}
	})

	invalid := map[string]*ldap.ExtendedResponse{
		"UnexpectedName": {Name: ext.OIDCancel},
		"EmptyValue":     {Value: []byte{}},
		"NonEmptyValue":  {Value: []byte("extra")},
	}
	for name, resp := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := resp.Unmarshal[ext.CancelResponse](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}

func TestCancel(t *testing.T) {
	t.Parallel()

	t.Run("NoSession", func(t *testing.T) {
		t.Parallel()
		if _, err := ext.Cancel(t.Context(), &ext.CancelRequest{ID: 1}); err == nil {
			t.Error("Cancel() without session error = nil, want non-nil")
		}
	})

	t.Run("Session", func(t *testing.T) {
		t.Parallel()

		searchStarted := make(chan struct{})
		var mux ldap.ServeMux
		mux.HandleSearch(func(ctx context.Context, _ ldap.SearchWriter, _ *ldap.SearchRequest) error {
			close(searchStarted)
			<-ctx.Done()
			return ctx.Err()
		})
		mux.HandleExtended(ext.OIDCancel, ext.Cancel)

		clientConn, serverConn := net.Pipe()
		srv := &ldap.Server{Handler: &mux}
		defer srv.Close()
		if err := srv.Serve(&oneConnListener{conn: serverConn}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve() error = %v, want net.ErrClosed", err)
		}

		sess, err := ldap.NewClientSession(t.Context(), clientConn, nil)
		if err != nil {
			t.Fatalf("NewClientSession() error = %v", err)
		}
		defer sess.Close()
		client := &ldap.Client{Transport: sess}

		search, err := client.Search(t.Context(), &ldap.SearchRequest{
			Filter: &filter.Present{Attribute: "objectClass"},
		})
		if err != nil {
			t.Fatalf("Search() error = %v", err)
		}
		defer search.Close()

		searchErrCh := make(chan error, 1)
		go func() {
			_, err := search.Collect()
			searchErrCh <- err
		}()
		<-searchStarted

		if err := search.Cancel(t.Context()); err != nil {
			t.Fatalf("Cancel() error = %v, want nil", err)
		}
		if ldapErr, ok := errors.AsType[*ldap.Error](<-searchErrCh); !ok || ldapErr.Code != ldap.ResultCanceled {
			t.Fatalf("Search error = %#v, want ResultCanceled", ldapErr)
		}
	})

	t.Run("NoSuchOperation", func(t *testing.T) {
		t.Parallel()

		var mux ldap.ServeMux
		mux.HandleExtended(ext.OIDCancel, ext.Cancel)

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		srv := &ldap.Server{Handler: &mux}
		defer srv.Close()
		if err := srv.Serve(&oneConnListener{conn: serverConn}); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve() error = %v, want net.ErrClosed", err)
		}

		c := ldap.NewConn(clientConn)
		req, err := (&ext.CancelRequest{ID: 999}).MarshalExtended()
		if err != nil {
			t.Fatalf("MarshalExtended() error = %v", err)
		}
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: req}); err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
		msg, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage() error = %v", err)
		}
		extResp, ok := msg.Op.(*ldap.ExtendedResponse)
		if !ok {
			t.Fatalf("response op = %T, want *ExtendedResponse", msg.Op)
		}
		_, err = extResp.Unmarshal[ext.CancelResponse]()
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || ldapErr.Code != ldap.ResultNoSuchOperation {
			t.Fatalf("Cancel(999) error = %#v, want ResultNoSuchOperation", err)
		}
	})
}
