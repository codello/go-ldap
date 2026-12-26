package ldap_test

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"testing"
	"time"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestConn_RoundTripAndEOF(t *testing.T) {
	t.Parallel()

	clientNet, serverNet := net.Pipe()
	client := ldap.NewConn(clientNet)
	server := ldap.NewConn(serverNet)
	defer server.Close()

	want := []ldap.Message{
		{
			ID: 1,
			Op: &ldap.BindRequest{
				Version:        3,
				Name:           "cn=admin",
				Authentication: &ldap.SimpleAuth{Password: []byte("secret")},
			},
		},
		{
			ID: 2,
			Op: &ldap.SearchRequest{
				BaseObject:   "dc=example,dc=com",
				Scope:        ldap.ScopeWholeSubtree,
				DerefAliases: ldap.DerefNever,
				Filter:       &filter.Present{Attribute: "objectClass"},
				Attributes:   []string{"cn"},
			},
		},
		{
			ID: 3,
			Op: &ldap.UnbindRequest{},
		},
	}

	errCh := make(chan error, 1)
	go func() {
		for _, m := range want {
			if err := client.WriteMessage(m); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- client.Close()
	}()

	for i, w := range want {
		got, err := server.ReadMessage()
		if err != nil {
			t.Fatalf("message %d: ReadMessage() error = %v", i, err)
		}
		if !reflect.DeepEqual(got, w) {
			t.Fatalf("message %d:\ngot:  %#v\nwant: %#v", i, got, w)
		}
	}

	if _, err := server.ReadMessage(); err != io.EOF {
		t.Fatalf("ReadMessage() after close error = %v, want io.EOF", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("writer error = %v", err)
	}
}

func TestConn_FullDuplexConcurrent(t *testing.T) {
	t.Parallel()

	aNet, bNet := net.Pipe()
	a := ldap.NewConn(aNet)
	b := ldap.NewConn(bNet)
	defer a.Close()
	defer b.Close()

	const count = 20
	errCh := make(chan error, 2)

	// Run concurrent reads and writes on both ends to exercise full-duplex safety under -race.
	go func() {
		for i := range count {
			msg := ldap.Message{ID: ldap.MessageID(i + 1), Op: &ldap.UnbindRequest{}}
			if err := a.WriteMessage(msg); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()
	go func() {
		for i := range count {
			msg := ldap.Message{ID: ldap.MessageID(i + 1), Op: &ldap.BindResponse{Code: ldap.ResultSuccess}}
			if err := b.WriteMessage(msg); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	readDone := make(chan error, 1)
	go func() {
		for range count {
			if _, err := b.ReadMessage(); err != nil {
				readDone <- err
				return
			}
		}
		readDone <- nil
	}()

	for range count {
		if _, err := a.ReadMessage(); err != nil {
			t.Fatalf("a.ReadMessage() error = %v", err)
		}
	}
	if err := <-readDone; err != nil {
		t.Fatalf("b.ReadMessage() error = %v", err)
	}
	for range 2 {
		if err := <-errCh; err != nil {
			t.Fatalf("WriteMessage() error = %v", err)
		}
	}
}

func TestConn_MaxMessageSize(t *testing.T) {
	t.Parallel()

	msg := ldap.Message{ID: 1, Op: &ldap.BindResponse{Code: ldap.ResultSuccess}}
	wire, err := ber.Marshal(msg, ldap.EncodingOptions)
	if err != nil {
		t.Fatalf("ber.Marshal() error = %v", err)
	}
	hdr, _, err := ber.RawValue(wire).Header()
	if err != nil {
		t.Fatalf("RawValue.Header() error = %v", err)
	}

	limitCases := map[string]struct {
		limit   int
		wantErr error
	}{
		"ExactLimitAllowed":     {limit: hdr.Length},
		"OneByteOverRejected":   {limit: hdr.Length - 1, wantErr: ldap.ErrMessageTooLarge},
		"ZeroDisablesLimit":     {limit: 0},
		"NegativeDisablesLimit": {limit: -1},
	}
	for name, tc := range limitCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cNet, sNet := net.Pipe()
			c, s := ldap.NewConn(cNet), ldap.NewConn(sNet)
			defer c.Close()
			defer s.Close()
			s.MaxMessageSize = tc.limit

			go func() { _ = c.WriteMessage(msg) }()
			got, err := s.ReadMessage()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ReadMessage() error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadMessage() error = %v", err)
			}
			if !reflect.DeepEqual(got, msg) {
				t.Fatalf("got %#v, want %#v", got, msg)
			}
		})
	}

	t.Run("HugeHeaderRejectedBeforeBody", func(t *testing.T) {
		t.Parallel()

		cNet, sNet := net.Pipe()
		s := ldap.NewConn(sNet)
		defer cNet.Close()
		defer s.Close()
		s.MaxMessageSize = 1024

		// Send only the outer TLV header claiming 100 MiB and keep the pipe open.
		go func() {
			_, _ = cNet.Write(mustHex(t, "30 84 06 40 00 00"))
		}()

		_, err := s.ReadMessage()
		if !errors.Is(err, ldap.ErrMessageTooLarge) {
			t.Fatalf("ReadMessage() error = %v, want ErrMessageTooLarge", err)
		}
	})

	t.Run("UpdatedBetweenMessages", func(t *testing.T) {
		t.Parallel()

		cNet, sNet := net.Pipe()
		c, s := ldap.NewConn(cNet), ldap.NewConn(sNet)
		defer c.Close()
		defer s.Close()

		small := ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}}
		large := ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{
				Version:        3,
				Name:           "cn=admin,dc=example,dc=com",
				Authentication: &ldap.SimpleAuth{Password: []byte("a-longer-secret-password")},
			},
		}

		go func() {
			_ = c.WriteMessage(small)
			_ = c.WriteMessage(large)
		}()

		s.MaxMessageSize = 16
		if _, err := s.ReadMessage(); err != nil {
			t.Fatalf("first ReadMessage() error = %v", err)
		}

		s.MaxMessageSize = 0
		got, err := s.ReadMessage()
		if err != nil {
			t.Fatalf("second ReadMessage() error = %v", err)
		}
		if !reflect.DeepEqual(got, large) {
			t.Fatalf("got %#v, want %#v", got, large)
		}
	})
}

func TestConn_ReadErrors(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		setup     func(t *testing.T, client net.Conn, server *ldap.Conn)
		wantErr   error
		wantDec   bool
		notDecErr bool
	}{
		"IndefiniteLength": {
			setup: func(t *testing.T, client net.Conn, _ *ldap.Conn) {
				t.Helper()
				go func() { _, _ = client.Write(mustHex(t, "30 80 02 01 01 42 00 00 00")) }()
			},
			wantDec: true,
		},
		"WrongOuterTag": {
			setup: func(t *testing.T, client net.Conn, _ *ldap.Conn) {
				t.Helper()
				go func() { _, _ = client.Write(mustHex(t, "04 03 66 6f 6f")) }()
			},
			wantDec: true,
		},
		"InvalidSubstringsOrder": {
			setup: func(t *testing.T, client net.Conn, _ *ldap.Conn) {
				t.Helper()
				wire := "30 28 02 01 01 " +
					"63 23 " +
					"04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 " +
					"a4 0f 04 02 63 6e 30 09 81 01 61 80 01 62 04 00 " +
					"30 00"
				go func() { _, _ = client.Write(mustHex(t, wire)) }()
			},
			wantDec: true,
		},
		"TruncatedStream": {
			setup: func(t *testing.T, client net.Conn, _ *ldap.Conn) {
				t.Helper()
				go func() {
					_, _ = client.Write(mustHex(t, "30 0c 02 01 01"))
					_ = client.Close()
				}()
			},
			wantErr: io.ErrUnexpectedEOF,
		},
		"ReadDeadlineIsTransportError": {
			setup: func(t *testing.T, _ net.Conn, server *ldap.Conn) {
				t.Helper()
				if err := server.NetConn().SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatalf("SetReadDeadline() error = %v", err)
				}
			},
			wantErr:   os.ErrDeadlineExceeded,
			notDecErr: true,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cNet, sNet := net.Pipe()
			s := ldap.NewConn(sNet)
			defer cNet.Close()
			defer s.Close()
			s.MaxMessageSize = 1024

			tc.setup(t, cNet, s)

			_, err := s.ReadMessage()
			if tc.wantDec {
				decErr, ok := errors.AsType[*ldap.DecodeError](err)
				if !ok {
					t.Fatalf("ReadMessage() error = %T (%v), want *ldap.DecodeError", err, err)
				}
				if decErr.Unwrap() == nil {
					t.Fatal("DecodeError.Unwrap() = nil, want underlying cause")
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadMessage() error = %v, want %v", err, tc.wantErr)
			}
			if tc.notDecErr {
				if _, ok := errors.AsType[*ldap.DecodeError](err); ok {
					t.Fatalf("transport error must not be wrapped in *ldap.DecodeError: %v", err)
				}
			}
		})
	}
}

func TestConn_WriteInvalidWritesNothing(t *testing.T) {
	t.Parallel()

	cNet, sNet := net.Pipe()
	c := ldap.NewConn(cNet)
	defer c.Close()
	defer sNet.Close()

	if err := c.WriteMessage(ldap.Message{ID: 1}); err == nil {
		t.Fatal("WriteMessage() with nil Op succeeded, want error")
	}

	_ = c.Close()
	buf := make([]byte, 1)
	n, err := sNet.Read(buf)
	if n != 0 || err != io.EOF {
		t.Fatalf("peer Read() = (%d, %v), want (0, io.EOF)", n, err)
	}
}

func TestConn_ReadMessageDoesNotReadAhead(t *testing.T) {
	t.Parallel()

	cNet, sNet := net.Pipe()
	server := ldap.NewConn(sNet)
	defer cNet.Close()
	defer server.Close()

	msg, err := ber.Marshal(ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}}, ldap.EncodingOptions)
	if err != nil {
		t.Fatalf("ber.Marshal() error = %v", err)
	}
	trailing := []byte("trailing-bytes")
	go func() {
		_, _ = cNet.Write(append(append([]byte(nil), msg...), trailing...))
	}()

	if _, err := server.ReadMessage(); err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}

	got := make([]byte, len(trailing))
	if _, err := io.ReadFull(server.NetConn(), got); err != nil {
		t.Fatalf("io.ReadFull(NetConn) error = %v", err)
	}
	if string(got) != string(trailing) {
		t.Fatalf("remaining bytes = %q, want %q", got, trailing)
	}
}

func TestConn_Upgrade(t *testing.T) {
	t.Parallel()

	t.Run("TLS", func(t *testing.T) {
		t.Parallel()

		cert := mustSelfSignedCert(t)
		serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
		clientTLS := &tls.Config{InsecureSkipVerify: true}

		cNet, sNet := net.Pipe()
		client := ldap.NewConn(cNet)
		server := ldap.NewConn(sNet)
		server.MaxMessageSize = 4096
		defer client.Close()
		defer server.Close()

		startTLSReq := ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}}
		startTLSResp := ldap.Message{ID: 1, Op: &ldap.ExtendedResponse{Code: ldap.ResultSuccess}}
		postTLSReq := ldap.Message{
			ID: 2,
			Op: &ldap.BindRequest{
				Version:        3,
				Name:           "cn=alice",
				Authentication: &ldap.SimpleAuth{Password: []byte("secret")},
			},
		}

		ctx := t.Context()
		errCh := make(chan error, 1)
		go func() {
			if err := client.WriteMessage(startTLSReq); err != nil {
				errCh <- err
				return
			}
			if _, err := client.ReadMessage(); err != nil {
				errCh <- err
				return
			}
			if err := client.Upgrade(func(nc net.Conn) (net.Conn, error) {
				tc := tls.Client(nc, clientTLS)
				return tc, tc.HandshakeContext(ctx)
			}); err != nil {
				errCh <- err
				return
			}
			if err := client.WriteMessage(postTLSReq); err != nil {
				errCh <- err
				return
			}
			errCh <- client.Close()
		}()

		gotStartTLS := mustRead(t, server)
		if !reflect.DeepEqual(gotStartTLS, startTLSReq) {
			t.Fatalf("got %#v, want %#v", gotStartTLS, startTLSReq)
		}
		mustWrite(t, server, startTLSResp)

		if err := server.Upgrade(func(nc net.Conn) (net.Conn, error) {
			tc := tls.Server(nc, serverTLS)
			return tc, tc.HandshakeContext(ctx)
		}); err != nil {
			t.Fatalf("server Upgrade() error = %v", err)
		}

		if _, ok := server.NetConn().(*tls.Conn); !ok {
			t.Fatalf("server.NetConn() = %T, want *tls.Conn", server.NetConn())
		}
		if server.MaxMessageSize != 4096 {
			t.Fatalf("server.MaxMessageSize = %d, want 4096", server.MaxMessageSize)
		}

		gotPostTLS := mustRead(t, server)
		if !reflect.DeepEqual(gotPostTLS, postTLSReq) {
			t.Fatalf("got %#v, want %#v", gotPostTLS, postTLSReq)
		}
		if _, err := server.ReadMessage(); err != io.EOF {
			t.Fatalf("server ReadMessage() after TLS close error = %v, want io.EOF", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("client error = %v", err)
		}
	})

	sentinel := errors.New("handshake failed")
	errCases := map[string]struct {
		fn      func(net.Conn) (net.Conn, error)
		wantErr error
	}{
		"NilConnReturned": {
			fn: func(net.Conn) (net.Conn, error) { return nil, nil }, //nolint:nilnil // Tests Upgrade rejecting (nil, nil).
		},
		"ErrorReturned": {
			fn:      func(net.Conn) (net.Conn, error) { return nil, sentinel },
			wantErr: sentinel,
		},
	}
	for name, tc := range errCases {
		t.Run("ErrorKeepsConn/"+name, func(t *testing.T) {
			t.Parallel()
			cNet, sNet := net.Pipe()
			c := ldap.NewConn(cNet)
			defer c.Close()
			defer sNet.Close()

			err := c.Upgrade(tc.fn)
			if err == nil {
				t.Fatal("Upgrade() = nil, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("Upgrade() error = %v, want %v", err, tc.wantErr)
			}
			if c.NetConn() != cNet {
				t.Fatal("NetConn() changed after failed Upgrade")
			}
		})
	}

	t.Run("NilFuncPanics", func(t *testing.T) {
		t.Parallel()
		cNet, sNet := net.Pipe()
		c := ldap.NewConn(cNet)
		defer c.Close()
		defer sNet.Close()

		assertPanics(t, func() { _ = c.Upgrade(nil) })
	})
}

func TestConn_WriteMessageEncodeError(t *testing.T) {
	t.Parallel()

	t.Run("ValidationError", func(t *testing.T) {
		t.Parallel()

		cNet, sNet := net.Pipe()
		client := ldap.NewConn(cNet)
		server := ldap.NewConn(sNet)
		defer client.Close()
		defer server.Close()

		// Non-nil empty Referral violates SIZE (1..MAX).
		err := client.WriteMessage(ldap.Message{
			ID: 1,
			Op: &ldap.BindResponse{Code: ldap.ResultReferral, Referral: []ldap.URI{}},
		})
		if _, ok := errors.AsType[*ldap.EncodeError](err); !ok {
			t.Fatalf("WriteMessage() error = %T (%v), want *ldap.EncodeError", err, err)
		}
		if _, ok := errors.AsType[*ber.EncodeError](err); !ok {
			t.Fatalf("EncodeError does not unwrap to *ber.EncodeError: %v", err)
		}

		// No bytes were written, so a subsequent valid message succeeds cleanly.
		want := ldap.Message{ID: 2, Op: &ldap.UnbindRequest{}}
		go func() { _ = client.WriteMessage(want) }()
		if got := mustRead(t, server); !reflect.DeepEqual(got, want) {
			t.Fatalf("ReadMessage() after EncodeError = %#v, want %#v", got, want)
		}
	})

	t.Run("TransportErrorNotWrapped", func(t *testing.T) {
		t.Parallel()

		cNet, sNet := net.Pipe()
		client := ldap.NewConn(cNet)
		_ = sNet.Close()
		defer client.Close()

		err := client.WriteMessage(ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}})
		if err == nil {
			t.Fatal("WriteMessage() on closed pipe = nil, want error")
		}
		if _, ok := errors.AsType[*ldap.EncodeError](err); ok {
			t.Fatalf("transport error wrapped in *ldap.EncodeError: %v", err)
		}
	})
}
