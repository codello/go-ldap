package ldap

import (
	"cmp"
	"time"
)

// Default limit values used by [DefaultLimits].
const (
	defaultAnonMaxMessageSize = 256 << 10 // 256 KiB
	defaultAuthMaxMessageSize = 4 << 20   // 4 MiB
	defaultAnonMaxPending     = 100
	defaultAuthMaxPending     = 1000
	defaultReadTimeout        = 30 * time.Second
	defaultWriteTimeout       = 30 * time.Second
)

// Limits configures per-session resource limits and timeouts on a [Server].
//
// For every field, a zero value selects the default from [DefaultLimits], and
// a negative value disables the limit or timeout.
type Limits struct {
	// MaxMessageSize is the maximum contents length of an incoming message in
	// bytes, excluding its outer TLV header. Exceeding it disconnects the
	// session with [ResultProtocolError].
	MaxMessageSize int

	// MaxPending is the maximum number of concurrent requests allowed on a
	// session. Synchronous requests do not count toward this limit. Exceeding
	// it disconnects the session with [ResultUnavailable].
	MaxPending int

	// IdleTimeout is the maximum duration a session may remain idle between
	// messages while no requests are in progress. [DefaultLimits] leaves this
	// disabled (0). Exceeding it disconnects the session with
	// [ResultUnavailable].
	IdleTimeout time.Duration

	// ReadTimeout is the maximum duration allowed to read the remainder of a
	// message after its first byte arrives. Exceeding it disconnects the
	// session with [ResultUnavailable].
	ReadTimeout time.Duration

	// WriteTimeout is the maximum duration allowed to write a single outgoing
	// message.
	WriteTimeout time.Duration
}

// DefaultLimits returns the default [Limits] for s.
// Authenticated sessions receive higher message-size and pending-request
// limits than anonymous sessions. IdleTimeout is disabled by default.
func DefaultLimits(s *Session) Limits {
	l := Limits{
		MaxMessageSize: defaultAnonMaxMessageSize,
		MaxPending:     defaultAnonMaxPending,
		ReadTimeout:    defaultReadTimeout,
		WriteTimeout:   defaultWriteTimeout,
	}
	if s != nil && !s.AuthzID().IsAnonymous() {
		l.MaxMessageSize = defaultAuthMaxMessageSize
		l.MaxPending = defaultAuthMaxPending
	}
	return l
}

// sessionLimits resolves the effective [Limits] for sess, replacing zero fields
// with values from [DefaultLimits].
func (s *Server) sessionLimits(sess *Session) Limits {
	if s.SessionLimits == nil {
		return DefaultLimits(sess)
	}
	l := s.SessionLimits(sess)
	if l.MaxMessageSize != 0 && l.MaxPending != 0 &&
		l.ReadTimeout != 0 && l.WriteTimeout != 0 {
		return l
	}
	def := DefaultLimits(sess)
	l.MaxMessageSize = cmp.Or(l.MaxMessageSize, def.MaxMessageSize)
	l.MaxPending = cmp.Or(l.MaxPending, def.MaxPending)
	l.ReadTimeout = cmp.Or(l.ReadTimeout, def.ReadTimeout)
	l.WriteTimeout = cmp.Or(l.WriteTimeout, def.WriteTimeout)
	return l
}
