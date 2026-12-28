package ext_test

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"codello.dev/ldap"
)

type extendedRoundTripCase[T any, W ldap.ExtendedRequest | ldap.ExtendedResponse] struct {
	in   T
	wire W
}

// testExtendedRoundTrip verifies MarshalExtended (including nil receiver) and
// UnmarshalExtended for each case.
func testExtendedRoundTrip[
	T any,
	W ldap.ExtendedRequest | ldap.ExtendedResponse,
	PT interface {
		*T
		ldap.ExtendedMarshaler[W]
		ldap.ExtendedUnmarshaler[W]
	},
](t *testing.T, cases map[string]extendedRoundTripCase[T, W]) {
	t.Helper()

	var nilPtr PT
	if _, err := nilPtr.MarshalExtended(); err == nil {
		t.Error("nil.MarshalExtended() error = nil, want non-nil")
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			in := tc.in
			raw, err := PT(&in).MarshalExtended()
			if err != nil {
				t.Fatalf("MarshalExtended() error = %v", err)
			}
			if !reflect.DeepEqual(raw, &tc.wire) {
				t.Errorf("MarshalExtended() = %#v, want %#v", raw, &tc.wire)
			}

			var got T
			if err := PT(&got).UnmarshalExtended(raw); err != nil {
				t.Fatalf("UnmarshalExtended() error = %v", err)
			}
			if !reflect.DeepEqual(got, tc.in) {
				t.Errorf("UnmarshalExtended() = %#v, want %#v", got, tc.in)
			}
		})
	}
}

// testExtendedUnmarshalErrors verifies that UnmarshalExtended returns an error
// for each case.
func testExtendedUnmarshalErrors[
	T any,
	W ldap.ExtendedRequest | ldap.ExtendedResponse,
	PT interface {
		*T
		ldap.ExtendedUnmarshaler[W]
	},
](t *testing.T, cases map[string]*W) {
	t.Helper()
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var dst T
			if err := PT(&dst).UnmarshalExtended(raw); err == nil {
				t.Fatal("UnmarshalExtended() error = nil, want non-nil")
			}
		})
	}
}

// testExtendedNonSuccessError verifies that UnmarshalExtended returns an
// *ldap.Error preserving want when resp.Code is not ResultSuccess.
func testExtendedNonSuccessError[
	T any,
	PT interface {
		*T
		ldap.ExtendedUnmarshaler[ldap.ExtendedResponse]
	},
](t *testing.T, want ldap.Result) {
	t.Helper()
	var dst T
	err := PT(&dst).UnmarshalExtended(&ldap.ExtendedResponse{Result: want})
	ldapErr, ok := errors.AsType[*ldap.Error](err)
	if !ok || !reflect.DeepEqual(ldapErr.Result, want) {
		t.Fatalf("UnmarshalExtended() error = %#v, want *ldap.Error with %+v", err, want)
	}
}

type singleConnListener struct {
	conn net.Conn
	done chan struct{}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.conn != nil {
		c := l.conn
		l.conn = nil
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (*singleConnListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }
