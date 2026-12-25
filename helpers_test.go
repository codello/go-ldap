package ldap_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"codello.dev/ldap"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "\n", ""))
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

func mustSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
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

func startServer(t *testing.T, srv *ldap.Server) *pipeListener {
	t.Helper()
	ln := newPipeListener()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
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

func assertNoticeOfDisconnection(t *testing.T, msg ldap.Message, wantCode ldap.ResultCode) {
	t.Helper()
	if msg.ID != 0 {
		t.Fatalf("Notice of Disconnection ID = %d, want 0", msg.ID)
	}
	ext, ok := msg.Op.(*ldap.ExtendedResponse)
	if !ok {
		t.Fatalf("Notice of Disconnection Op = %T, want *ldap.ExtendedResponse", msg.Op)
	}
	if ext.Name != ldap.OIDNoticeOfDisconnection {
		t.Fatalf("Notice of Disconnection Name = %q, want %q", ext.Name, ldap.OIDNoticeOfDisconnection)
	}
	if ext.Code != wantCode {
		t.Fatalf("Notice of Disconnection Code = %v, want %v", ext.Code, wantCode)
	}
}

func assertDisconnectNotice(t *testing.T, c *ldap.Conn, wantCode ldap.ResultCode) {
	t.Helper()
	notice, err := c.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage(Notice) error = %v", err)
	}
	assertNoticeOfDisconnection(t, notice, wantCode)
	if _, err := c.ReadMessage(); err != io.EOF {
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
