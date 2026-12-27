package ldap_test

import (
	"context"
	"crypto/tls"
	"reflect"
	"sync/atomic"
	"testing"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestIsRootDSESearch(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		req  *ldap.SearchRequest
		want bool
	}{
		"RootBase":     {&ldap.SearchRequest{BaseObject: "", Scope: ldap.ScopeBaseObject}, true},
		"NonEmptyBase": {&ldap.SearchRequest{BaseObject: "dc=example,dc=com", Scope: ldap.ScopeBaseObject}, false},
		"SingleLevel":  {&ldap.SearchRequest{BaseObject: "", Scope: ldap.ScopeSingleLevel}, false},
		"WholeSubtree": {&ldap.SearchRequest{BaseObject: "", Scope: ldap.ScopeWholeSubtree}, false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := ldap.IsRootDSESearch(tc.req); got != tc.want {
				t.Errorf("IsRootDSESearch(%#v) = %t, want %t", tc.req, got, tc.want)
			}
		})
	}
}

func TestRootDSE_Attributes(t *testing.T) {
	t.Parallel()

	baseDN := ldap.MustParseDN("dc=example,dc=com")
	schemaDN := ldap.MustParseDN("cn=Subschema")
	const (
		oidExt  ldap.OID = "1.3.6.1.4.1.4203.1.11.3"
		oidCtrl ldap.OID = "1.2.840.113556.1.4.319"
		oidFeat ldap.OID = "1.3.6.1.4.1.4203.1.5.1"
	)

	tests := map[string]struct {
		dse  ldap.RootDSE
		want []ldap.PartialAttribute
	}{
		"ZeroValueDefaults": {
			dse: ldap.RootDSE{},
			want: []ldap.PartialAttribute{
				{Type: "objectClass", Values: [][]byte{[]byte("top")}},
				{Type: "supportedLDAPVersion", Values: [][]byte{[]byte("3")}},
			},
		},
		"AllFieldsAndDeduplication": {
			dse: ldap.RootDSE{
				NamingContexts:          []ldap.DN{baseDN, baseDN},
				SupportedExtensions:     []ldap.OID{oidExt, oidExt},
				SupportedControls:       []ldap.OID{oidCtrl},
				SupportedSASLMechanisms: []string{"PLAIN", "EXTERNAL", "PLAIN"},
				SupportedFeatures:       []ldap.OID{oidFeat},
				AltServers:              []ldap.URI{"ldap://backup.example.com"},
				SubschemaSubentry:       schemaDN,
				Attributes: []ldap.PartialAttribute{
					{Type: "description", Values: [][]byte{[]byte("test directory")}},
					{Type: "emptyUser"},
				},
				OperationalAttributes: []ldap.PartialAttribute{
					{Type: "vendorName", Values: [][]byte{[]byte("keydap")}},
					{Type: "emptyOp"},
				},
			},
			want: []ldap.PartialAttribute{
				{Type: "objectClass", Values: [][]byte{[]byte("top")}},
				{Type: "description", Values: [][]byte{[]byte("test directory")}},
				{Type: "supportedLDAPVersion", Values: [][]byte{[]byte("3")}},
				{Type: "namingContexts", Values: [][]byte{[]byte("dc=example,dc=com")}},
				{Type: "supportedExtension", Values: [][]byte{[]byte(oidExt)}},
				{Type: "supportedControl", Values: [][]byte{[]byte(oidCtrl)}},
				{Type: "supportedSASLMechanisms", Values: [][]byte{[]byte("PLAIN"), []byte("EXTERNAL")}},
				{Type: "supportedFeatures", Values: [][]byte{[]byte(oidFeat)}},
				{Type: "altServer", Values: [][]byte{[]byte("ldap://backup.example.com")}},
				{Type: "subschemaSubentry", Values: [][]byte{[]byte("cn=Subschema")}},
				{Type: "vendorName", Values: [][]byte{[]byte("keydap")}},
			},
		},
		"CustomObjectClassAndVersions": {
			dse: ldap.RootDSE{
				SupportedLDAPVersions: []int{2, 3, 3},
				Attributes: []ldap.PartialAttribute{
					{Type: "objectClass", Values: [][]byte{[]byte("top"), []byte("extensibleObject")}},
				},
			},
			want: []ldap.PartialAttribute{
				{Type: "objectClass", Values: [][]byte{[]byte("top"), []byte("extensibleObject")}},
				{Type: "supportedLDAPVersion", Values: [][]byte{[]byte("2"), []byte("3")}},
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var mux ldap.ServeMux
			mux.HandleSearch(tc.dse.ServeSearch)

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject: "",
					Scope:      ldap.ScopeBaseObject,
					Filter:     &filter.Present{Attribute: "objectClass"},
				},
			})

			if len(w.written) != 2 {
				t.Fatalf("wrote %d responses, want 2 (entry + done)", len(w.written))
			}
			entry, ok := w.written[0].resp.(*ldap.SearchResultEntry)
			if !ok {
				t.Fatalf("first response = %T, want *SearchResultEntry", w.written[0].resp)
			}
			if entry.ObjectName != "" {
				t.Errorf("ObjectName = %q, want empty", entry.ObjectName)
			}
			if !reflect.DeepEqual(entry.Attributes, tc.want) {
				t.Errorf("Attributes =\n%#v\nwant\n%#v", entry.Attributes, tc.want)
			}
		})
	}
}

func TestRootDSE_Filter(t *testing.T) {
	t.Parallel()

	var dse ldap.RootDSE

	tests := map[string]struct {
		flt       filter.Filter
		wantMatch bool
	}{
		"ObjectClassPresent":     {&filter.Present{Attribute: "objectClass"}, true},
		"ObjectClassPresentCase": {&filter.Present{Attribute: "OBJECTCLASS"}, true},
		"OtherPresent":           {&filter.Present{Attribute: "cn"}, false},
		"EqualNotMatched":        {&filter.Equal{Attribute: "objectClass", Value: []byte("top")}, false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var mux ldap.ServeMux
			mux.HandleSearch(dse.ServeSearch)

			w := &fakeResponseWriter{}
			mux.ServeLDAP(t.Context(), w, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject: "",
					Scope:      ldap.ScopeBaseObject,
					Filter:     tc.flt,
				},
			})

			wantWrites := 1
			if tc.wantMatch {
				wantWrites = 2
			}
			if len(w.written) != wantWrites {
				t.Fatalf("wrote %d messages, want %d (match=%t)", len(w.written), wantWrites, tc.wantMatch)
			}
		})
	}
}

func TestRootDSE_AutoStartTLS(t *testing.T) {
	t.Parallel()

	cert := mustSelfSignedCert(t)
	const oidWhoAmI ldap.OID = "1.3.6.1.4.1.4203.1.11.3"

	tests := map[string]struct {
		tlsCfg                  *tls.Config
		disableProtocolDefaults bool
		explicitExts            []ldap.OID
		wantExts                [][]byte
	}{
		"WithTLSCerts": {
			tlsCfg:       &tls.Config{Certificates: []tls.Certificate{cert}},
			explicitExts: []ldap.OID{oidWhoAmI},
			wantExts:     [][]byte{[]byte(oidWhoAmI), []byte(ldap.OIDStartTLS)},
		},
		"DeduplicatesExplicitStartTLS": {
			tlsCfg:       &tls.Config{Certificates: []tls.Certificate{cert}},
			explicitExts: []ldap.OID{ldap.OIDStartTLS},
			wantExts:     [][]byte{[]byte(ldap.OIDStartTLS)},
		},
		"WithoutTLSCerts": {
			tlsCfg:       nil,
			explicitExts: []ldap.OID{oidWhoAmI},
			wantExts:     [][]byte{[]byte(oidWhoAmI)},
		},
		"DisableProtocolDefaults": {
			tlsCfg:                  &tls.Config{Certificates: []tls.Certificate{cert}},
			disableProtocolDefaults: true,
			explicitExts:            []ldap.OID{oidWhoAmI},
			wantExts:                [][]byte{[]byte(oidWhoAmI)},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := &ldap.Server{
				TLSConfig:               tc.tlsCfg,
				DisableProtocolDefaults: tc.disableProtocolDefaults,
				Handler: ldap.RootDSEHandler(&ldap.ServeMux{}, func(context.Context) ldap.RootDSE {
					return ldap.RootDSE{SupportedExtensions: tc.explicitExts}
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{
					BaseObject: "",
					Scope:      ldap.ScopeBaseObject,
					Filter:     &filter.Present{Attribute: "objectClass"},
				},
			})

			msg := mustRead(t, c)
			entry, ok := msg.Op.(*ldap.SearchResultEntry)
			if !ok {
				t.Fatalf("first response = %#v, want *SearchResultEntry", msg.Op)
			}
			done := mustRead(t, c)
			if sr, ok := done.Op.(*ldap.SearchResultDone); !ok || sr.Code != ldap.ResultSuccess {
				t.Fatalf("second response = %#v, want SearchResultDone(success)", done.Op)
			}
			gotExts := findAttr(entry.Attributes, "supportedExtension")
			if !reflect.DeepEqual(gotExts, tc.wantExts) {
				t.Fatalf("supportedExtension = %q, want %q", gotExts, tc.wantExts)
			}
		})
	}
}

func TestRootDSEHandler(t *testing.T) {
	t.Parallel()

	t.Run("DynamicAndDelegation", func(t *testing.T) {
		t.Parallel()

		cert := mustSelfSignedCert(t)
		var nextCalled atomic.Int32

		var mux ldap.ServeMux
		mux.HandleBind(func(ctx context.Context, req *ldap.BindRequest) (*ldap.BindResponse, error) {
			ldap.SessionFromContext(ctx).SetAuthzID(ldap.DNAuthzID(ldap.MustParseDN(req.Name)))
			return nil, nil //nolint:nilnil // HandleBind interprets (nil, nil) as ResultSuccess.
		})
		mux.HandleSearch(func(_ context.Context, _ ldap.SearchWriter, _ *ldap.SearchRequest) error {
			nextCalled.Add(1)
			return nil
		})
		mux.HandleDel(func(_ context.Context, _ *ldap.DelRequest) error {
			nextCalled.Add(1)
			return nil
		})

		handler := ldap.RootDSEHandler(&mux, func(ctx context.Context) ldap.RootDSE {
			sess := ldap.SessionFromContext(ctx)
			dse := ldap.RootDSE{}
			if !sess.AuthzID().IsAnonymous() {
				dse.NamingContexts = []ldap.DN{ldap.MustParseDN("dc=example,dc=com")}
			}
			if _, tlsActive := sess.TLSConnectionState(); tlsActive {
				dse.SupportedSASLMechanisms = []string{"PLAIN"}
			}
			return dse
		})

		srv := &ldap.Server{Handler: handler}
		c := dialServer(t, startServer(t, srv))

		// Anonymous plaintext session: no namingContexts, no PLAIN mechanism.
		mustWrite(t, c, ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{
				BaseObject: "",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			},
			Controls: []ldap.Control{{Type: "1.2.3.4", Critical: false}},
		})
		entry := mustRead(t, c).Op.(*ldap.SearchResultEntry)
		if got := findAttr(entry.Attributes, "namingContexts"); len(got) != 0 {
			t.Fatalf("namingContexts before bind = %q, want none", got)
		}
		if got := findAttr(entry.Attributes, "supportedSASLMechanisms"); len(got) != 0 {
			t.Fatalf("supportedSASLMechanisms before TLS = %q, want none", got)
		}
		_ = mustRead(t, c) // SearchResultDone

		// Bind updates session identity; subsequent Root DSE reflects it.
		resp := roundTrip(t, c, ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{Version: 3, Name: "cn=alice", Authentication: &ldap.SimpleAuth{}},
		})
		if br, ok := resp.Op.(*ldap.BindResponse); !ok || br.Code != ldap.ResultSuccess {
			t.Fatalf("Bind = %#v, want ResultSuccess", resp.Op)
		}

		mustWrite(t, c, ldap.Message{
			ID: 3,
			Op: &ldap.SearchRequest{
				BaseObject: "",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			},
		})
		entry = mustRead(t, c).Op.(*ldap.SearchResultEntry)
		wantNC := [][]byte{[]byte("dc=example,dc=com")}
		if got := findAttr(entry.Attributes, "namingContexts"); !reflect.DeepEqual(got, wantNC) {
			t.Fatalf("namingContexts after bind = %q, want %q", got, wantNC)
		}
		_ = mustRead(t, c) // SearchResultDone

		// Non-Root-DSE searches and other ops delegate to next.
		roundTrip(t, c, ldap.Message{
			ID: 4,
			Op: &ldap.SearchRequest{BaseObject: "dc=example,dc=com", Scope: ldap.ScopeBaseObject, Filter: &filter.Present{Attribute: "cn"}},
		})
		roundTrip(t, c, ldap.Message{
			ID: 5,
			Op: &ldap.SearchRequest{BaseObject: "", Scope: ldap.ScopeWholeSubtree, Filter: &filter.Present{Attribute: "cn"}},
		})
		roundTrip(t, c, ldap.Message{ID: 6, Op: &ldap.DelRequest{Entry: "cn=x"}})

		if got := nextCalled.Load(); got != 3 {
			t.Fatalf("next called %d times, want 3", got)
		}

		// Over TLS, dynamic callback sees TLSConnectionState and advertises PLAIN.
		tlsSrv := &ldap.Server{
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
			Handler:   handler,
		}
		ln := newPipeListener()
		serveBackground(t, tlsSrv, func() { _ = tlsSrv.ServeTLS(ln, "", "") })
		tc := dialTLSServer(t, ln)

		mustWrite(t, tc, ldap.Message{
			ID: 1,
			Op: &ldap.SearchRequest{
				BaseObject: "",
				Scope:      ldap.ScopeBaseObject,
				Filter:     &filter.Present{Attribute: "objectClass"},
			},
		})
		entry = mustRead(t, tc).Op.(*ldap.SearchResultEntry)
		wantSASL := [][]byte{[]byte("PLAIN")}
		if got := findAttr(entry.Attributes, "supportedSASLMechanisms"); !reflect.DeepEqual(got, wantSASL) {
			t.Fatalf("SASL mechanisms over TLS = %q, want %q", got, wantSASL)
		}
		_ = mustRead(t, tc) // SearchResultDone
	})

	t.Run("RejectsCriticalControl", func(t *testing.T) {
		t.Parallel()

		var fnCalled, nextCalled bool
		h := ldap.RootDSEHandler(
			ldap.HandlerFunc(func(context.Context, ldap.ResponseWriter, ldap.Message) { nextCalled = true }),
			func(context.Context) ldap.RootDSE {
				fnCalled = true
				return ldap.RootDSE{}
			},
		)

		w := &fakeResponseWriter{}
		h.ServeLDAP(t.Context(), w, ldap.Message{
			ID:       1,
			Op:       &ldap.SearchRequest{BaseObject: "", Scope: ldap.ScopeBaseObject, Filter: &filter.Present{Attribute: "objectClass"}},
			Controls: []ldap.Control{{Type: "1.2.3.4", Critical: true}},
		})

		if fnCalled || nextCalled {
			t.Fatalf("fnCalled=%t nextCalled=%t, want both false", fnCalled, nextCalled)
		}
		if len(w.written) != 1 {
			t.Fatalf("wrote %d responses, want 1", len(w.written))
		}
		if sr, ok := w.written[0].resp.(*ldap.SearchResultDone); !ok || sr.Code != ldap.ResultUnavailableCriticalExtension {
			t.Fatalf("response = %#v, want ResultUnavailableCriticalExtension", w.written[0].resp)
		}
	})

	t.Run("PanicsOnNilArgs", func(t *testing.T) {
		t.Parallel()

		assertPanics(t, func() {
			ldap.RootDSEHandler(nil, func(context.Context) ldap.RootDSE { return ldap.RootDSE{} })
		})
		assertPanics(t, func() {
			ldap.RootDSEHandler(&ldap.ServeMux{}, nil)
		})
	})
}

func findAttr(attrs []ldap.PartialAttribute, name string) [][]byte {
	for _, a := range attrs {
		if a.Type == name {
			return a.Values
		}
	}
	return nil
}
