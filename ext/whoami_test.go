package ext_test

import (
	"context"
	"net"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/ext"
)

func TestWhoAmI_Codec(t *testing.T) {
	t.Parallel()

	t.Run("RequestRoundTrip", func(t *testing.T) {
		t.Parallel()
		testExtendedRoundTrip(t, map[string]extendedRoundTripCase[ext.WhoAmIRequest, ldap.ExtendedRequest]{
			"Empty": {
				in:   ext.WhoAmIRequest{},
				wire: ldap.ExtendedRequest{Name: ext.OIDWhoAmI},
			},
		})
	})

	t.Run("RequestErrors", func(t *testing.T) {
		t.Parallel()
		testExtendedUnmarshalErrors[ext.WhoAmIRequest](t, map[string]*ldap.ExtendedRequest{
			"Nil":           nil,
			"WrongOID":      {Name: "1.2.3.4"},
			"EmptyValue":    {Name: ext.OIDWhoAmI, Value: []byte{}},
			"NonEmptyValue": {Name: ext.OIDWhoAmI, Value: []byte("extra")},
		})
	})

	t.Run("ResponseRoundTrip", func(t *testing.T) {
		t.Parallel()
		testExtendedRoundTrip(t, map[string]extendedRoundTripCase[ext.WhoAmIResponse, ldap.ExtendedResponse]{
			"Anonymous": {
				in:   ext.WhoAmIResponse{},
				wire: ldap.ExtendedResponse{Code: ldap.ResultSuccess, Value: []byte{}},
			},
			"User": {
				in:   ext.WhoAmIResponse{AuthzID: ldap.UserAuthzID("xxyyz@EXAMPLE.NET")},
				wire: ldap.ExtendedResponse{Code: ldap.ResultSuccess, Value: []byte("u:xxyyz@EXAMPLE.NET")},
			},
			"DN": {
				in:   ext.WhoAmIResponse{AuthzID: ldap.DNAuthzID(ldap.MustParseDN("cn=alice,dc=example,dc=com"))},
				wire: ldap.ExtendedResponse{Code: ldap.ResultSuccess, Value: []byte("dn:cn=alice,dc=example,dc=com")},
			},
		})
	})

	t.Run("ResponseAbsentValueIsAnonymous", func(t *testing.T) {
		t.Parallel()

		raw := &ldap.ExtendedResponse{Code: ldap.ResultSuccess}
		got, err := raw.Unmarshal[ext.WhoAmIResponse]()
		if err != nil {
			t.Fatalf("Unmarshal() error = %v", err)
		}
		if !got.AuthzID.IsAnonymous() {
			t.Errorf("AuthzID = %q, want anonymous", got.AuthzID)
		}
	})

	t.Run("ResponseErrors", func(t *testing.T) {
		t.Parallel()
		testExtendedUnmarshalErrors[ext.WhoAmIResponse](t, map[string]*ldap.ExtendedResponse{
			"Nil":            nil,
			"NonSuccess":     {Code: ldap.ResultInsufficientAccessRights},
			"UnexpectedName": {Code: ldap.ResultSuccess, Name: ext.OIDWhoAmI, Value: []byte{}},
			"InvalidAuthzID": {Code: ldap.ResultSuccess, Value: []byte("not-valid")},
		})
	})

	t.Run("ResponseNonSuccessReturnsLDAPError", func(t *testing.T) {
		t.Parallel()
		testExtendedNonSuccessError[ext.WhoAmIResponse](t, ldap.Result{
			Code:              ldap.ResultInsufficientAccessRights,
			DiagnosticMessage: "denied",
		})
	})
}

func TestWhoAmI_Handler(t *testing.T) {
	t.Parallel()

	t.Run("WithoutSessionReturnsAnonymous", func(t *testing.T) {
		t.Parallel()

		resp, err := ext.WhoAmI(t.Context(), &ext.WhoAmIRequest{})
		if err != nil {
			t.Fatalf("WhoAmI() error = %v", err)
		}
		if !resp.AuthzID.IsAnonymous() {
			t.Errorf("AuthzID = %q, want anonymous", resp.AuthzID)
		}
	})

	t.Run("ServeMuxIntegration", func(t *testing.T) {
		t.Parallel()

		aliceID := ldap.DNAuthzID(ldap.MustParseDN("uid=alice,dc=example,dc=com"))

		var mux ldap.ServeMux
		mux.HandleBind(func(ctx context.Context, _ *ldap.BindRequest) (*ldap.BindResponse, error) {
			ldap.SessionFromContext(ctx).SetAuthzID(aliceID)
			return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
		})
		mux.HandleExtended(ext.OIDWhoAmI, ext.WhoAmI)

		srv := &ldap.Server{Handler: &mux}
		clientConn, serverConn := net.Pipe()
		ln := &singleConnListener{conn: serverConn, done: make(chan struct{})}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = srv.Serve(ln)
		}()
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = srv.Close()
			<-done
		})

		c := ldap.NewConn(clientConn)

		// 1. Anonymous Who Am I.
		req, err := (&ext.WhoAmIRequest{}).MarshalExtended()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.WriteMessage(ldap.Message{ID: 1, Op: req}); err != nil {
			t.Fatal(err)
		}
		msg, err := c.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		rawResp, ok := msg.Op.(*ldap.ExtendedResponse)
		if !ok || rawResp.Code != ldap.ResultSuccess {
			t.Fatalf("anonymous response = %#v, want success ExtendedResponse", msg.Op)
		}
		who, err := rawResp.Unmarshal[ext.WhoAmIResponse]()
		if err != nil || !who.AuthzID.IsAnonymous() {
			t.Fatalf("anonymous WhoAmI = (%+v, %v), want anonymous", who, err)
		}

		// 2. Bind as alice, then Who Am I.
		if err := c.WriteMessage(ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{}},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ReadMessage(); err != nil {
			t.Fatal(err)
		}

		if err := c.WriteMessage(ldap.Message{ID: 3, Op: req}); err != nil {
			t.Fatal(err)
		}
		msg, err = c.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		rawResp, ok = msg.Op.(*ldap.ExtendedResponse)
		if !ok || rawResp.Code != ldap.ResultSuccess {
			t.Fatalf("authenticated response = %#v, want success ExtendedResponse", msg.Op)
		}
		who, err = rawResp.Unmarshal[ext.WhoAmIResponse]()
		if err != nil || who.AuthzID != aliceID {
			t.Fatalf("authenticated WhoAmI = (%+v, %v), want %q", who, err, aliceID)
		}

		// 3. Invalid Who Am I with requestValue returns protocolError.
		if err := c.WriteMessage(ldap.Message{
			ID: 4,
			Op: &ldap.ExtendedRequest{Name: ext.OIDWhoAmI, Value: []byte("unexpected")},
		}); err != nil {
			t.Fatal(err)
		}
		msg, err = c.ReadMessage()
		if err != nil {
			t.Fatal(err)
		}
		rawResp, ok = msg.Op.(*ldap.ExtendedResponse)
		if !ok || rawResp.Code != ldap.ResultProtocolError {
			t.Fatalf("invalid request response = %#v, want protocolError", msg.Op)
		}
	})
}
