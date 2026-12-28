package ldap_test

import (
	"errors"
	"testing"

	"codello.dev/ldap"
)

func TestOID_IsValid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		oid  ldap.OID
		want bool
	}{
		"StartTLS":     {"1.3.6.1.4.1.1466.20037", true},
		"TwoArcs":      {"1.2", true},
		"ZeroArcs":     {"0.0", true},
		"MiddleZero":   {"1.0.2", true},
		"LargeUUIDArc": {"2.25.329800735698586629295641978511506172918", true},
		"Empty":        {"", false},
		"SingleArc":    {"1", false},
		"LeadingZero":  {"01.2", false},
		"DoubleZero":   {"1.00", false},
		"LeadingDot":   {".1.2", false},
		"TrailingDot":  {"1.2.", false},
		"EmptyArc":     {"1..2", false},
		"NonDigit":     {"1.2a", false},
		"Whitespace":   {" 1.2", false},
		"Negative":     {"-1.2", false},
		"PlusSign":     {"+1.2", false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := tc.oid.IsValid(); got != tc.want {
				t.Errorf("OID(%q).IsValid() = %t, want %t", tc.oid, got, tc.want)
			}
		})
	}
}

func TestCheckCriticalControls(t *testing.T) {
	t.Parallel()

	const (
		oidA ldap.OID = "1.2.3.1"
		oidB ldap.OID = "1.2.3.2"
		oidC ldap.OID = "1.2.3.3"
	)

	tests := map[string]struct {
		controls  []ldap.Control
		supported []ldap.OID
		wantErr   bool
	}{
		"Empty": {
			wantErr: false,
		},
		"NonCriticalUnsupported": {
			controls: []ldap.Control{{Type: oidA, Critical: false}},
			wantErr:  false,
		},
		"CriticalSupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}, {Type: oidB, Critical: true}},
			supported: []ldap.OID{oidB, oidA},
			wantErr:   false,
		},
		"CriticalUnsupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}},
			supported: []ldap.OID{oidB},
			wantErr:   true,
		},
		"MixedSupportedAndUnsupported": {
			controls:  []ldap.Control{{Type: oidA, Critical: true}, {Type: oidC, Critical: true}},
			supported: []ldap.OID{oidA, oidB},
			wantErr:   true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := ldap.CheckCriticalControls(tc.controls, tc.supported...)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("CheckCriticalControls() error = %v, want nil", err)
				}
				return
			}
			ldapErr, ok := errors.AsType[*ldap.Error](err)
			if !ok || ldapErr.Code != ldap.ResultUnavailableCriticalExtension {
				t.Fatalf("CheckCriticalControls() error = %v, want *ldap.Error with unavailableCriticalExtension", err)
			}
		})
	}
}

const testControlOID ldap.OID = "1.3.6.1.4.1.99999.100"

type testControl struct {
	Value string
}

func (c *testControl) UnmarshalControl(ctrl ldap.Control) error {
	if ctrl.Type != testControlOID {
		return ldap.ErrUnexpectedControl
	}
	if string(ctrl.Value) == "bad" {
		return errors.New("bad value")
	}
	c.Value = string(ctrl.Value)
	return nil
}

func TestControl_MarshalControl(t *testing.T) {
	t.Parallel()

	want := ldap.Control{Type: testControlOID, Critical: true, Value: []byte("raw")}
	var m ldap.ControlMarshaler = want
	got, err := m.MarshalControl()
	if err != nil {
		t.Fatalf("MarshalControl() error = %v", err)
	}
	if got.Type != want.Type || got.Critical != want.Critical || string(got.Value) != string(want.Value) {
		t.Errorf("MarshalControl() = %#v, want %#v", got, want)
	}
}

func TestControl_Unmarshal(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		ctrl           ldap.Control
		want           testControl
		wantErr        bool
		wantUnexpected bool
	}{
		"Valid": {
			ctrl: ldap.Control{Type: testControlOID, Value: []byte("ok")},
			want: testControl{Value: "ok"},
		},
		"WrongOID": {
			ctrl:           ldap.Control{Type: "1.2.3.4", Value: []byte("ok")},
			wantErr:        true,
			wantUnexpected: true,
		},
		"Malformed": {
			ctrl:    ldap.Control{Type: testControlOID, Value: []byte("bad")},
			wantErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := tc.ctrl.Unmarshal[testControl]()
			if tc.wantErr {
				if err == nil {
					t.Fatal("Unmarshal() error = nil, want non-nil")
				}
				if tc.wantUnexpected && !errors.Is(err, ldap.ErrUnexpectedControl) {
					t.Errorf("Unmarshal() error = %v, want ErrUnexpectedControl", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if got != tc.want {
				t.Errorf("Unmarshal() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLookupControl(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		controls []ldap.Control
		want     testControl
		wantOK   bool
		wantErr  bool
	}{
		"Empty": {},
		"Absent": {
			controls: []ldap.Control{{Type: "1.2.3.4", Value: []byte("other")}},
		},
		"Found": {
			controls: []ldap.Control{
				{Type: "1.2.3.4", Value: []byte("other")},
				{Type: testControlOID, Value: []byte("hello")},
			},
			want:   testControl{Value: "hello"},
			wantOK: true,
		},
		"Duplicate": {
			controls: []ldap.Control{
				{Type: testControlOID, Value: []byte("a")},
				{Type: testControlOID, Value: []byte("b")},
			},
			wantErr: true,
		},
		"Malformed": {
			controls: []ldap.Control{{Type: testControlOID, Value: []byte("bad")}},
			wantErr:  true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok, err := ldap.LookupControl[testControl](tc.controls)
			if tc.wantErr {
				if err == nil {
					t.Fatal("LookupControl() error = nil, want non-nil")
				}
				if ok {
					t.Fatal("LookupControl() ok = true on error, want false")
				}
				return
			}
			if err != nil {
				t.Fatalf("LookupControl() error = %v", err)
			}
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("LookupControl() = (%+v, %t), want (%+v, %t)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

const testExtOID ldap.OID = "1.3.6.1.4.1.99999.101"

type testExtReq struct {
	Payload string
}

func (r *testExtReq) UnmarshalExtended(req *ldap.ExtendedRequest) error {
	if req == nil || req.Name != testExtOID {
		return errors.New("unexpected request")
	}
	if string(req.Value) == "bad" {
		return errors.New("bad request")
	}
	r.Payload = string(req.Value)
	return nil
}

type testExtResp struct {
	Payload string
	Fail    bool
}

func (r *testExtResp) MarshalExtended() (*ldap.ExtendedResponse, error) {
	if r.Fail {
		return nil, errors.New("marshal failed")
	}
	return &ldap.ExtendedResponse{
		Code:  ldap.ResultSuccess,
		Name:  testExtOID,
		Value: []byte(r.Payload),
	}, nil
}

func (r *testExtResp) UnmarshalExtended(resp *ldap.ExtendedResponse) error {
	if resp == nil || resp.Name != testExtOID {
		return errors.New("unexpected response")
	}
	r.Payload = string(resp.Value)
	return nil
}

func TestExtended_Unmarshal(t *testing.T) {
	t.Parallel()

	t.Run("Request", func(t *testing.T) {
		t.Parallel()

		req := &ldap.ExtendedRequest{Name: testExtOID, Value: []byte("ping")}
		got, err := req.Unmarshal[testExtReq]()
		if err != nil || got.Payload != "ping" {
			t.Fatalf("Unmarshal() = (%+v, %v), want ({Payload: ping}, nil)", got, err)
		}

		raw, err := req.Unmarshal[ldap.ExtendedRequest]()
		if err != nil || raw.Name != testExtOID || string(raw.Value) != "ping" {
			t.Fatalf("Unmarshal[ExtendedRequest]() = (%+v, %v)", raw, err)
		}

		if _, err := (&ldap.ExtendedRequest{Name: testExtOID, Value: []byte("bad")}).Unmarshal[testExtReq](); err == nil {
			t.Fatal("Unmarshal(bad) error = nil, want non-nil")
		}
		var nilReq *ldap.ExtendedRequest
		if _, err := nilReq.Unmarshal[testExtReq](); err == nil {
			t.Fatal("nil.Unmarshal() error = nil, want non-nil")
		}
		if _, err := nilReq.MarshalExtended(); err == nil {
			t.Fatal("nil.MarshalExtended() error = nil, want non-nil")
		}
	})

	t.Run("Response", func(t *testing.T) {
		t.Parallel()

		resp := &ldap.ExtendedResponse{Code: ldap.ResultSuccess, Name: testExtOID, Value: []byte("pong")}
		got, err := resp.Unmarshal[testExtResp]()
		if err != nil || got.Payload != "pong" {
			t.Fatalf("Unmarshal() = (%+v, %v), want ({Payload: pong}, nil)", got, err)
		}

		raw, err := resp.Unmarshal[ldap.ExtendedResponse]()
		if err != nil || raw.Name != testExtOID || string(raw.Value) != "pong" {
			t.Fatalf("Unmarshal[ExtendedResponse]() = (%+v, %v)", raw, err)
		}

		if _, err := (&ldap.ExtendedResponse{Name: "1.2.3.4"}).Unmarshal[testExtResp](); err == nil {
			t.Fatal("Unmarshal(wrong OID) error = nil, want non-nil")
		}
		var nilResp *ldap.ExtendedResponse
		if _, err := nilResp.Unmarshal[testExtResp](); err == nil {
			t.Fatal("nil.Unmarshal() error = nil, want non-nil")
		}
		if _, err := nilResp.MarshalExtended(); err == nil {
			t.Fatal("nil.MarshalExtended() error = nil, want non-nil")
		}
	})
}
