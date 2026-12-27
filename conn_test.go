package ldap_test

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"codello.dev/asn1/ber"
	"codello.dev/ldap"
)

func TestConn_ReadMessage(t *testing.T) {
	t.Parallel()

	t.Run("Errors", func(t *testing.T) {
		t.Parallel()

		// Covers each documented error bullet on Conn.ReadMessage.
		tests := map[string]struct {
			setup func(t *testing.T, client net.Conn, server *ldap.Conn)
			check func(t *testing.T, err error)
		}{
			"EOF": {
				setup: func(_ *testing.T, client net.Conn, _ *ldap.Conn) {
					_ = client.Close()
				},
				check: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, io.EOF) {
						t.Fatalf("ReadMessage() error = %v, want io.EOF", err)
					}
				},
			},
			"UnexpectedEOF": {
				setup: func(_ *testing.T, client net.Conn, _ *ldap.Conn) {
					go func() {
						_, _ = client.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01})
						_ = client.Close()
					}()
				},
				check: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatalf("ReadMessage() error = %v, want io.ErrUnexpectedEOF", err)
					}
					if _, ok := errors.AsType[*ldap.DecodeError](err); ok {
						t.Fatalf("transport error wrapped in *ldap.DecodeError: %v", err)
					}
				},
			},
			"MessageTooLarge": {
				setup: func(_ *testing.T, client net.Conn, server *ldap.Conn) {
					server.MaxMessageSize = 1024
					// Send only the outer TLV header claiming 100 MiB and keep the pipe open.
					go func() {
						_, _ = client.Write([]byte{0x30, 0x84, 0x06, 0x40, 0x00, 0x00})
					}()
				},
				check: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, ldap.ErrMessageTooLarge) {
						t.Fatalf("ReadMessage() error = %v, want ErrMessageTooLarge", err)
					}
				},
			},
			"DecodeError": {
				setup: func(_ *testing.T, client net.Conn, _ *ldap.Conn) {
					go func() { _, _ = client.Write([]byte{0x04, 0x03, 'f', 'o', 'o'}) }()
				},
				check: func(t *testing.T, err error) {
					t.Helper()
					decErr, ok := errors.AsType[*ldap.DecodeError](err)
					if !ok {
						t.Fatalf("ReadMessage() error = %T (%v), want *ldap.DecodeError", err, err)
					}
					if decErr.Unwrap() == nil {
						t.Fatal("DecodeError.Unwrap() = nil, want underlying cause")
					}
				},
			},
			"TransportError": {
				setup: func(t *testing.T, _ net.Conn, server *ldap.Conn) {
					t.Helper()
					if err := server.NetConn().SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
						t.Fatalf("SetReadDeadline() error = %v", err)
					}
				},
				check: func(t *testing.T, err error) {
					t.Helper()
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("ReadMessage() error = %v, want os.ErrDeadlineExceeded", err)
					}
					if _, ok := errors.AsType[*ldap.DecodeError](err); ok {
						t.Fatalf("transport error wrapped in *ldap.DecodeError: %v", err)
					}
				},
			},
		}

		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				cNet, sNet := net.Pipe()
				s := ldap.NewConn(sNet)
				defer cNet.Close()
				defer s.Close()

				tc.setup(t, cNet, s)
				_, err := s.ReadMessage()
				tc.check(t, err)
			})
		}
	})

	t.Run("NoReadAhead", func(t *testing.T) {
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
	})

	t.Run("MaxMessageSize", func(t *testing.T) {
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

		t.Run("UpdatedBetweenMessages", func(t *testing.T) {
			t.Parallel()

			cNet, sNet := net.Pipe()
			c, s := ldap.NewConn(cNet), ldap.NewConn(sNet)
			defer c.Close()
			defer s.Close()

			small := ldap.Message{ID: 1, Op: &ldap.UnbindRequest{}}
			large := ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=a-longer-dn,dc=example,dc=com"}}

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
	})
}

func TestConn_WriteMessage(t *testing.T) {
	t.Parallel()

	t.Run("RoundTrip", func(t *testing.T) {
		t.Parallel()

		clientNet, serverNet := net.Pipe()
		client := ldap.NewConn(clientNet)
		server := ldap.NewConn(serverNet)
		defer server.Close()

		want := []ldap.Message{
			{ID: 1, Op: &ldap.DelRequest{Entry: "cn=admin"}},
			{ID: 2, Op: &ldap.UnbindRequest{}},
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

		if _, err := server.ReadMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("ReadMessage() after close error = %v, want io.EOF", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("writer error = %v", err)
		}
	})

	t.Run("FullDuplexConcurrent", func(t *testing.T) {
		t.Parallel()

		aNet, bNet := net.Pipe()
		a := ldap.NewConn(aNet)
		b := ldap.NewConn(bNet)
		defer a.Close()
		defer b.Close()

		const count = 20
		errCh := make(chan error, 2)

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
	})

	t.Run("EncodeErrorWritesNothing", func(t *testing.T) {
		t.Parallel()

		cNet, sNet := net.Pipe()
		client := ldap.NewConn(cNet)
		server := ldap.NewConn(sNet)
		defer client.Close()
		defer server.Close()

		err := client.WriteMessage(ldap.Message{ID: 1})
		encErr, ok := errors.AsType[*ldap.EncodeError](err)
		if !ok {
			t.Fatalf("WriteMessage() error = %T (%v), want *ldap.EncodeError", err, err)
		}
		if encErr.Unwrap() == nil {
			t.Fatal("EncodeError.Unwrap() = nil, want underlying cause")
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

type closeTrackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestConn_Upgrade(t *testing.T) {
	t.Parallel()

	t.Run("TLS", func(t *testing.T) {
		t.Parallel()

		cert := mustSelfSignedCert(t)
		serverTLS := &tls.Config{Certificates: []tls.Certificate{cert}}

		cNet, sNet := net.Pipe()
		client := ldap.NewConn(cNet)
		server := ldap.NewConn(sNet)
		defer client.Close()

		startTLSReq := ldap.Message{ID: 1, Op: &ldap.ExtendedRequest{Name: ldap.OIDStartTLS}}
		startTLSResp := ldap.Message{ID: 1, Op: &ldap.ExtendedResponse{Code: ldap.ResultSuccess}}
		postTLSReq := ldap.Message{ID: 2, Op: &ldap.DelRequest{Entry: "cn=alice"}}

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
				tc := tls.Client(nc, &tls.Config{InsecureSkipVerify: true})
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

		var upgraded *closeTrackingConn
		if err := server.Upgrade(func(nc net.Conn) (net.Conn, error) {
			tc := tls.Server(nc, serverTLS)
			if err := tc.HandshakeContext(ctx); err != nil {
				return nil, err
			}
			upgraded = &closeTrackingConn{Conn: tc}
			return upgraded, nil
		}); err != nil {
			t.Fatalf("server Upgrade() error = %v", err)
		}

		if server.NetConn() != upgraded {
			t.Fatalf("server.NetConn() = %T, want upgraded conn", server.NetConn())
		}

		gotPostTLS := mustRead(t, server)
		if !reflect.DeepEqual(gotPostTLS, postTLSReq) {
			t.Fatalf("got %#v, want %#v", gotPostTLS, postTLSReq)
		}
		if _, err := server.ReadMessage(); !errors.Is(err, io.EOF) {
			t.Fatalf("server ReadMessage() after TLS close error = %v, want io.EOF", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("client error = %v", err)
		}

		_ = server.Close()
		if !upgraded.closed.Load() {
			t.Fatal("Conn.Close() did not close the upgraded connection")
		}
	})

	t.Run("ErrorKeepsConn", func(t *testing.T) {
		t.Parallel()
		cNet, sNet := net.Pipe()
		c := ldap.NewConn(cNet)
		defer c.Close()
		defer sNet.Close()

		sentinel := errors.New("handshake failed")
		err := c.Upgrade(func(net.Conn) (net.Conn, error) { return nil, sentinel })
		if !errors.Is(err, sentinel) {
			t.Fatalf("Upgrade() error = %v, want %v", err, sentinel)
		}
		if c.NetConn() != cNet {
			t.Fatal("NetConn() changed after failed Upgrade")
		}
	})

	t.Run("NilFuncPanics", func(t *testing.T) {
		t.Parallel()
		cNet, sNet := net.Pipe()
		c := ldap.NewConn(cNet)
		defer c.Close()
		defer sNet.Close()

		assertPanics(t, func() { _ = c.Upgrade(nil) })
	})
}
