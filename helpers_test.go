package ldap_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"codello.dev/ldap"
)

// benchConn is a non-allocating in-memory net.Conn that reads from r and
// discards writes. It intentionally does not implement io.ByteReader so
// tlv.Decoder uses the same buffering path as a real net.Conn.
type benchConn struct {
	r bytes.Reader
}

func (c *benchConn) Read(p []byte) (int, error)     { return c.r.Read(p) }
func (*benchConn) Write(p []byte) (int, error)      { return len(p), nil }
func (*benchConn) Close() error                     { return nil }
func (*benchConn) LocalAddr() net.Addr              { return pipeAddr("bench") }
func (*benchConn) RemoteAddr() net.Addr             { return pipeAddr("bench") }
func (*benchConn) SetDeadline(time.Time) error      { return nil }
func (*benchConn) SetReadDeadline(time.Time) error  { return nil }
func (*benchConn) SetWriteDeadline(time.Time) error { return nil }

type recordedResponse struct {
	resp     ldap.Response
	controls []ldap.Control
}

type fakeResponseWriter struct {
	mu      sync.Mutex
	written []recordedResponse
	err     error
}

func (f *fakeResponseWriter) WriteResponse(resp ldap.Response, controls ...ldap.Control) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.written = append(f.written, recordedResponse{resp: resp, controls: controls})
	return nil
}

func newTestLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

type textValue interface {
	fmt.Stringer
	encoding.TextAppender
	encoding.TextMarshaler
}

type textPtr[T any] interface {
	*T
	encoding.TextUnmarshaler
}

// testTextCodec verifies MarshalText, AppendText, and UnmarshalText round-trips
// for values of type T.
func testTextCodec[T textValue, P textPtr[T]](
	t *testing.T,
	cases map[string]T,
	equal func(a, b T) bool,
) {
	t.Helper()
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data, err := want.MarshalText()
			if err != nil {
				t.Fatalf("MarshalText() error = %v", err)
			}
			if string(data) != want.String() {
				t.Errorf("MarshalText() = %q, want %q", data, want.String())
			}

			appended, err := want.AppendText([]byte("pre:"))
			if err != nil {
				t.Fatalf("AppendText() error = %v", err)
			}
			if string(appended) != "pre:"+want.String() {
				t.Errorf("AppendText() = %q, want %q", appended, "pre:"+want.String())
			}

			var got T
			if err := P(&got).UnmarshalText(data); err != nil {
				t.Fatalf("UnmarshalText(%q) error = %v", data, err)
			}
			if !equal(got, want) {
				t.Errorf("UnmarshalText(%q) = %v, want %v", data, got, want)
			}
		})
	}
}

func mustSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	// Fixed validity window covers both wall-clock time and testing/synctest's epoch (2000-01-01).
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  key,
	}
}

// pipeListener is an in-memory net.Listener backed by net.Pipe connections.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr("pipe-listener") }

func (l *pipeListener) Dial() net.Conn {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client
	case <-l.done:
		_ = client.Close()
		_ = server.Close()
		return nil
	}
}

func (l *pipeListener) isClosed() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func serveBackground(t *testing.T, srv *ldap.Server, serve func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve()
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
}

func startServer(t *testing.T, srv *ldap.Server) *pipeListener {
	t.Helper()
	ln := newPipeListener()
	serveBackground(t, srv, func() { _ = srv.Serve(ln) })
	return ln
}

func dialServer(t *testing.T, ln *pipeListener) *ldap.Conn {
	t.Helper()
	nc := ln.Dial()
	if nc == nil {
		t.Fatal("pipeListener.Dial() returned nil (listener closed)")
	}
	c := ldap.NewConn(nc)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func dialTLSServer(t *testing.T, ln *pipeListener) *ldap.Conn {
	t.Helper()
	nc := ln.Dial()
	if nc == nil {
		t.Fatal("pipeListener.Dial() returned nil (listener closed)")
	}
	tc := tls.Client(nc, &tls.Config{InsecureSkipVerify: true})
	if err := tc.HandshakeContext(t.Context()); err != nil {
		_ = nc.Close()
		t.Fatalf("client HandshakeContext() error = %v", err)
	}
	c := ldap.NewConn(tc)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func upgradeClientTLS(t *testing.T, c *ldap.Conn) {
	t.Helper()
	if err := c.Upgrade(func(nc net.Conn) (net.Conn, error) {
		tc := tls.Client(nc, &tls.Config{InsecureSkipVerify: true})
		return tc, tc.HandshakeContext(t.Context())
	}); err != nil {
		t.Fatalf("client Upgrade() error = %v", err)
	}
}

func mustWrite(t *testing.T, c *ldap.Conn, msg ldap.Message) {
	t.Helper()
	if err := c.WriteMessage(msg); err != nil {
		t.Fatalf("WriteMessage(id=%d, %T) error = %v", msg.ID, msg.Op, err)
	}
}

func mustRead(t *testing.T, c *ldap.Conn) ldap.Message {
	t.Helper()
	msg, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
	return msg
}

func roundTrip(t *testing.T, c *ldap.Conn, msg ldap.Message) ldap.Message {
	t.Helper()
	mustWrite(t, c, msg)
	return mustRead(t, c)
}

func assertDisconnectNotice(t *testing.T, c *ldap.Conn, wantCode ldap.ResultCode) {
	t.Helper()
	notice := mustRead(t, c)
	if notice.ID != 0 {
		t.Fatalf("Notice of Disconnection ID = %d, want 0", notice.ID)
	}
	ext, ok := notice.Op.(*ldap.ExtendedResponse)
	if !ok {
		t.Fatalf("Notice of Disconnection Op = %T, want *ldap.ExtendedResponse", notice.Op)
	}
	if ext.Name != ldap.OIDNoticeOfDisconnection {
		t.Fatalf("Notice of Disconnection Name = %q, want %q", ext.Name, ldap.OIDNoticeOfDisconnection)
	}
	if ext.Code != wantCode {
		t.Fatalf("Notice of Disconnection Code = %v, want %v", ext.Code, wantCode)
	}
	if _, err := c.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadMessage after notice error = %v, want io.EOF", err)
	}
}

func assertPanics(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic, got none")
		}
	}()
	fn()
}
