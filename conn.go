package ldap

import (
	"errors"
	"net"

	"codello.dev/asn1/ber"
	"codello.dev/asn1/tlv"
)

// ErrMessageTooLarge is returned by [Conn.ReadMessage] when the encoded size of
// an incoming message exceeds [Conn.MaxMessageSize].
var ErrMessageTooLarge = errors.New("ldap: message too large")

// DecodeError reports a malformed LDAP message received by [Conn.ReadMessage].
// Transport errors from the underlying connection are not wrapped in DecodeError.
type DecodeError struct {
	Err error
}

// Error implements the [error] interface.
func (e *DecodeError) Error() string {
	if e.Err == nil {
		return "ldap: decode error"
	}
	return "ldap: decode error: " + e.Err.Error()
}

// Unwrap returns the underlying decode error.
func (e *DecodeError) Unwrap() error {
	return e.Err
}

// EncodeError reports an LDAP message that failed encoding in
// [Conn.WriteMessage]. Transport errors from the underlying connection are not
// wrapped in EncodeError.
type EncodeError struct {
	Err error
}

// Error implements the [error] interface.
func (e *EncodeError) Error() string {
	if e.Err == nil {
		return "ldap: encode error"
	}
	return "ldap: encode error: " + e.Err.Error()
}

// Unwrap returns the underlying encode error.
func (e *EncodeError) Unwrap() error {
	return e.Err
}

// Conn reads and writes LDAP [Message] values over a [net.Conn].
// It enforces the BER profile of RFC 4511, section 5.1 (see [EncodingOptions]).
//
// One goroutine may call [Conn.ReadMessage] while another calls
// [Conn.WriteMessage]. Concurrent calls to ReadMessage, concurrent calls to
// WriteMessage, or calls to [Conn.Upgrade] concurrent with any other method
// are not safe.
type Conn struct {
	// MaxMessageSize is the maximum contents length of an incoming message in
	// bytes, excluding its outer TLV header. A zero or negative value disables
	// the limit.
	//
	// Callers may change MaxMessageSize between calls to [Conn.ReadMessage].
	MaxMessageSize int

	conn net.Conn
	dec  tlv.Decoder

	// readMsg and writeMsg are reused to avoid allocations.
	readMsg  Message
	writeMsg Message
}

// NewConn returns a new [Conn] that reads and writes LDAP messages on conn.
func NewConn(conn net.Conn) *Conn {
	c := new(Conn)
	c.reset(conn)
	return c
}

// reset binds c to conn and resets its decoder while keeping
// [Conn.MaxMessageSize] and reusing the decoder buffer.
func (c *Conn) reset(conn net.Conn) {
	c.conn = conn
	c.dec.Reset(conn, EncodingOptions)
}

// Upgrade replaces the underlying [net.Conn] with the connection returned by
// fn, for example to negotiate TLS or a SASL security layer.
//
// After a successful upgrade, [Conn.Close] closes the new connection. On error,
// c continues to wrap the previous connection. Upgrade panics if fn is nil.
func (c *Conn) Upgrade(fn func(net.Conn) (net.Conn, error)) error {
	if fn == nil {
		panic("ldap: nil upgrade function")
	}
	upgraded, err := fn(c.conn)
	if err != nil {
		return err
	}
	if upgraded == nil {
		return errors.New("ldap: upgrade returned nil connection")
	}
	c.reset(upgraded)
	return nil
}

// NetConn returns the underlying network connection.
func (c *Conn) NetConn() net.Conn {
	return c.conn
}

// ReadMessage reads and decodes the next LDAP [Message] from c. It reads
// exactly the bytes of one valid [Message] and no additional bytes.
//
// ReadMessage can return the following errors:
//
//   - [io.EOF] if the connection closes cleanly at the message boundary.
//   - [io.ErrUnexpectedEOF] if the connection closes in the middle of a
//     message.
//   - [ErrMessageTooLarge] if the message size exceeds [Conn.MaxMessageSize].
//   - [*DecodeError] if the message is malformed.
//   - Other errors come from the underlying connection.
//
// After [ErrMessageTooLarge] or a [*DecodeError], the read stream of c cannot
// be resumed.
func (c *Conn) ReadMessage() (Message, error) {
	var msg Message
	h, err := c.dec.PeekHeader()
	if err == nil {
		if c.MaxMessageSize > 0 && h.Length > c.MaxMessageSize {
			return Message{}, ErrMessageTooLarge
		}
		err = ber.UnmarshalDecode(&c.dec, &c.readMsg)
		msg = c.readMsg
		c.readMsg = Message{}
	}
	if err == nil {
		return msg, nil
	}
	_, tlvSyntax := errors.AsType[*tlv.SyntaxError](err)
	_, berSyntax := errors.AsType[*ber.SyntaxError](err)
	_, berStruct := errors.AsType[*ber.StructuralError](err)
	if tlvSyntax || berSyntax || berStruct {
		return Message{}, &DecodeError{Err: err}
	}
	return Message{}, err
}

// WriteMessage encodes and writes msg to c. If encoding fails before writing
// starts, it returns an [*EncodeError] and writes no bytes to the underlying
// connection. Other errors come from the underlying connection.
func (c *Conn) WriteMessage(msg Message) error {
	c.writeMsg = msg
	err := ber.MarshalWrite(c.conn, &c.writeMsg, EncodingOptions)
	c.writeMsg = Message{}
	if err == nil {
		return nil
	}
	_, berEncode := errors.AsType[*ber.EncodeError](err)
	_, tlvSyntax := errors.AsType[*tlv.SyntaxError](err)
	if berEncode || tlvSyntax {
		return &EncodeError{Err: err}
	}
	return err
}

// Close closes the underlying network connection.
func (c *Conn) Close() error {
	return c.conn.Close()
}
