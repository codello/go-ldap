package ldap

import "net"

// peekConn wraps a [net.Conn] with a single-byte peek buffer so the server can
// wait for the next message (with an idle timeout or shutdown abort) without
// consuming bytes from the stream.
//
// peekConn intentionally does not implement [io.ByteReader] so [tlv.Decoder]
// keeps its own bounded reader and never reads past a message boundary.
type peekConn struct {
	net.Conn
	hasByte bool
	b       byte
}

// Peek blocks until at least one byte is available from the underlying
// connection, buffering that single byte for the next Read call.
func (p *peekConn) Peek() error {
	if p.hasByte {
		return nil
	}
	var buf [1]byte
	n, err := p.Conn.Read(buf[:])
	if n == 1 {
		p.b = buf[0]
		p.hasByte = true
		return nil
	}
	return err
}

// Read returns the peeked byte first, if present, and otherwise reads directly
// from the underlying connection.
func (p *peekConn) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if p.hasByte {
		dst[0] = p.b
		p.hasByte = false
		return 1, nil
	}
	return p.Conn.Read(dst)
}
