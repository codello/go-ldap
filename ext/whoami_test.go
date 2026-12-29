package ext_test

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/ext"
)

func TestWhoAmIRequest(t *testing.T) {
	t.Parallel()

	wire := &ldap.ExtendedRequest{Name: ext.OIDWhoAmI}
	if got, err := (&ext.WhoAmIRequest{}).MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
		t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
	}
	if _, err := wire.Unmarshal[ext.WhoAmIRequest](); err != nil {
		t.Errorf("Unmarshal() error = %v", err)
	}

	invalid := map[string]*ldap.ExtendedRequest{
		"WrongOID":      {Name: "1.2.3.4"},
		"EmptyValue":    {Name: ext.OIDWhoAmI, Value: []byte{}},
		"NonEmptyValue": {Name: ext.OIDWhoAmI, Value: []byte("extra")},
	}
	for name, req := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if _, err := req.Unmarshal[ext.WhoAmIRequest](); err == nil {
				t.Error("Unmarshal() error = nil, want non-nil")
			}
		})
	}
}

func TestWhoAmIResponse(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		id   ldap.AuthzID
		wire []byte
	}{
		"Anonymous": {ldap.AuthzID{}, []byte{}},
		"User":      {ldap.UserAuthzID("xxyyz@EXAMPLE.NET"), []byte("u:xxyyz@EXAMPLE.NET")},
		"DN":        {ldap.DNAuthzID(ldap.MustParseDN("cn=alice,dc=com")), []byte("dn:cn=alice,dc=com")},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			val := &ext.WhoAmIResponse{AuthzID: tc.id}
			wire := &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Value: tc.wire}
			if got, err := val.MarshalExtended(); err != nil || !reflect.DeepEqual(got, wire) {
				t.Errorf("MarshalExtended() = (%#v, %v), want %#v", got, err, wire)
			}
			if got, err := wire.Unmarshal[ext.WhoAmIResponse](); err != nil || *got != *val {
				t.Errorf("Unmarshal() = (%+v, %v), want %+v", got, err, val)
			}
		})
	}

	t.Run("AbsentValue", func(t *testing.T) {
		t.Parallel()
		got, err := (&ldap.ExtendedResponse{}).Unmarshal[ext.WhoAmIResponse]()
		if err != nil || !got.AuthzID.IsAnonymous() {
			t.Errorf("Unmarshal() = (%+v, %v), want anonymous", got, err)
		}
	})

	t.Run("ErrorResult", func(t *testing.T) {
		t.Parallel()
		want := ldap.Result{Code: ldap.ResultInsufficientAccessRights, DiagnosticMessage: "denied"}
		_, err := (&ldap.ExtendedResponse{Result: want}).Unmarshal[ext.WhoAmIResponse]()
		if ldapErr, ok := errors.AsType[*ldap.Error](err); !ok || !reflect.DeepEqual(ldapErr.Result, want) {
			t.Errorf("Unmarshal() error = %#v, want *ldap.Error with %+v", err, want)
		}
	})

	invalid := map[string]*ldap.ExtendedResponse{
		"UnexpectedName": {Name: ext.OIDWhoAmI, Value: []byte{}},
		"InvalidAuthzID": {Value: []byte("not-valid")},
	}
	for name, resp := range invalid {
		t.Run("Invalid/"+name, func(t *testing.T) {
			t.Parallel()
			if got, err := resp.Unmarshal[ext.WhoAmIResponse](); err == nil {
				t.Errorf("Unmarshal() = %+v, want error", got)
			}
		})
	}
}

// oneConnListener is a [net.Listener] that accepts conn and then fails.
type oneConnListener struct {
	net.Listener
	conn net.Conn
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if l.conn == nil {
		return nil, net.ErrClosed
	}
	conn := l.conn
	l.conn = nil
	return conn, nil
}

func (*oneConnListener) Close() error { return nil }

func TestWhoAmI(t *testing.T) {
	t.Parallel()

	t.Run("NoSession", func(t *testing.T) {
		t.Parallel()
		got, err := ext.WhoAmI(t.Context(), &ext.WhoAmIRequest{})
		if err != nil || !got.AuthzID.IsAnonymous() {
			t.Errorf("WhoAmI() = (%+v, %v), want anonymous", got, err)
		}
	})

	t.Run("Session", func(t *testing.T) {
		t.Parallel()

		alice := ldap.UserAuthzID("alice")
		var mux ldap.ServeMux
		mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
			ldap.SessionFromContext(ctx).SetAuthzID(alice)
			return &ldap.BindResponse{}, nil
		})
		mux.HandleExtended(ext.OIDWhoAmI, ext.WhoAmI)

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

		got, err := client.Extended[ext.WhoAmIResponse](t.Context(), &ext.WhoAmIRequest{})
		if err != nil || !got.AuthzID.IsAnonymous() {
			t.Fatalf("WhoAmI before bind = (%+v, %v), want anonymous", got, err)
		}
		if err := sess.SimpleBind(t.Context(), "", nil); err != nil {
			t.Fatalf("SimpleBind() error = %v", err)
		}
		got, err = client.Extended[ext.WhoAmIResponse](t.Context(), &ext.WhoAmIRequest{})
		if err != nil || got.AuthzID != alice {
			t.Fatalf("WhoAmI after bind = (%+v, %v), want %q", got, err, alice)
		}
	})
}
