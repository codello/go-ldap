package ldap_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"codello.dev/ldap"
	"codello.dev/ldap/filter"
)

func TestDefaultLimits(t *testing.T) {
	t.Parallel()

	anon := ldap.DefaultLimits(nil)
	if anon.MaxMessageSize <= 0 || anon.MaxPending <= 0 {
		t.Fatalf("anonymous DefaultLimits sizes must be positive: %+v", anon)
	}
	if anon.IdleTimeout != 0 {
		t.Fatalf("anonymous DefaultLimits.IdleTimeout = %v, want 0 (disabled)", anon.IdleTimeout)
	}
	if anon.ReadTimeout <= 0 || anon.WriteTimeout <= 0 {
		t.Fatalf("anonymous DefaultLimits read/write timeouts must be positive: %+v", anon)
	}

	authLimits := make(chan ldap.Limits, 1)
	srv := &ldap.Server{
		Handler: ldap.HandlerFunc(func(ctx context.Context, w ldap.ResponseWriter, _ ldap.Message) {
			sess := ldap.SessionFromContext(ctx)
			sess.SetAuthzID(ldap.DNAuthzID(ldap.MustParseDN("cn=alice")))
			authLimits <- ldap.DefaultLimits(sess)
			_ = w.WriteResponse(&ldap.BindResponse{Code: ldap.ResultSuccess})
		}),
	}
	c := dialServer(t, startServer(t, srv))

	roundTrip(t, c, ldap.Message{
		ID: 1,
		Op: &ldap.BindRequest{Version: 3, Authentication: &ldap.SimpleAuth{Password: []byte("pw")}},
	})

	auth := <-authLimits
	if auth.MaxMessageSize <= anon.MaxMessageSize {
		t.Errorf("authenticated MaxMessageSize = %d, want > anonymous %d", auth.MaxMessageSize, anon.MaxMessageSize)
	}
	if auth.MaxPending <= anon.MaxPending {
		t.Errorf("authenticated MaxPending = %d, want > anonymous %d", auth.MaxPending, anon.MaxPending)
	}
	if auth.IdleTimeout != 0 {
		t.Errorf("authenticated IdleTimeout = %v, want 0", auth.IdleTimeout)
	}
}

func TestLimits_ZeroSelectsDefault(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		srv := &ldap.Server{
			// Returning zero Limits must fall back to DefaultLimits (positive ReadTimeout).
			SessionLimits: func(*ldap.Session) ldap.Limits { return ldap.Limits{} },
		}
		ln := startServer(t, srv)
		raw := ln.dial(t)
		defer raw.Close()

		go func() { _, _ = raw.Write([]byte{0x30, 0x0c, 0x02, 0x01}) }()
		assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultUnavailable)
	})
}

func TestLimits_MaxMessageSize(t *testing.T) {
	t.Parallel()

	largeDel := ldap.Message{
		ID: 2,
		Op: &ldap.DelRequest{Entry: "cn=this-dn-exceeds-sixteen-bytes,dc=example,dc=com"},
	}

	tests := map[string]struct {
		limit          int
		wantDisconnect bool
	}{
		"PositiveDisconnects": {limit: 16, wantDisconnect: true},
		"NegativeDisables":    {limit: -1, wantDisconnect: false},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{MaxMessageSize: tc.limit}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			if tc.wantDisconnect {
				// Write asynchronously because net.Pipe is unbuffered and the server
				// rejects the header before reading the body.
				go func() { _ = c.WriteMessage(largeDel) }()
				assertDisconnectNotice(t, c, ldap.ResultProtocolError)
				return
			}
			roundTrip(t, c, largeDel)
		})
	}
}

func TestLimits_MaxPending(t *testing.T) {
	t.Parallel()

	t.Run("PositiveEnforcesAndExcludesSynchronous", func(t *testing.T) {
		t.Parallel()

		started := make(chan ldap.MessageID, 4)
		srv := &ldap.Server{
			DisableProtocolDefaults: true,
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{MaxPending: 1}
			},
			Handler: ldap.HandlerFunc(func(ctx context.Context, _ ldap.ResponseWriter, msg ldap.Message) {
				sess := ldap.SessionFromContext(ctx)
				switch op := msg.Op.(type) {
				case *ldap.SearchRequest:
					started <- msg.ID
					<-ctx.Done()
				case *ldap.AbandonRequest:
					sess.Abandon(op.MessageID)
					_ = sess.WaitHandlers(ctx)
				}
			}),
		}
		c := dialServer(t, startServer(t, srv))

		// Fill the single pending slot.
		mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started

		// Synchronous Abandon does not count toward MaxPending and frees the slot.
		mustWrite(t, c, ldap.Message{ID: 2, Op: &ldap.AbandonRequest{MessageID: 1}})

		// Refill the slot, then exceed MaxPending.
		mustWrite(t, c, ldap.Message{ID: 3, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		<-started

		mustWrite(t, c, ldap.Message{ID: 4, Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}}})
		assertDisconnectNotice(t, c, ldap.ResultUnavailable)
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()

		const count = 3
		started := make(chan struct{}, count)
		release := make(chan struct{})
		srv := &ldap.Server{
			SessionLimits: func(*ldap.Session) ldap.Limits {
				return ldap.Limits{MaxPending: -1}
			},
			Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
				started <- struct{}{}
				<-release
				_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
			}),
		}
		c := dialServer(t, startServer(t, srv))

		for i := range count {
			mustWrite(t, c, ldap.Message{ID: ldap.MessageID(i + 1), Op: &ldap.DelRequest{Entry: "cn=x"}})
		}
		for range count {
			<-started
		}
		close(release)
		for range count {
			mustRead(t, c)
		}
	})
}

func TestLimits_IdleTimeout(t *testing.T) {
	t.Parallel()

	t.Run("DisconnectsWhenIdle", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{IdleTimeout: 5 * time.Second}
				},
			}
			c := dialServer(t, startServer(t, srv))
			assertDisconnectNotice(t, c, ldap.ResultUnavailable)
		})
	})

	t.Run("NotIdleWhileInFlightThenTimesOut", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})

			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{IdleTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					close(started)
					<-release
					_ = w.WriteResponse(&ldap.SearchResultDone{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{
				ID: 1,
				Op: &ldap.SearchRequest{Filter: &filter.Present{Attribute: "cn"}},
			})
			<-started

			// Hold the request open longer than IdleTimeout; session must stay alive.
			time.Sleep(10 * time.Second)
			close(release)

			resp := mustRead(t, c)
			if resp.ID != 1 {
				t.Fatalf("response ID = %d, want 1", resp.ID)
			}

			// Once no requests are in flight, IdleTimeout must fire.
			assertDisconnectNotice(t, c, ldap.ResultUnavailable)
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{IdleTimeout: -1}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			time.Sleep(time.Hour)
			roundTrip(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
		})
	})
}

func TestLimits_ReadTimeout(t *testing.T) {
	t.Parallel()

	t.Run("PositiveDisconnects", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{
						IdleTimeout: -1,
						ReadTimeout: 5 * time.Second,
					}
				},
			}
			ln := startServer(t, srv)
			raw := ln.dial(t)
			defer raw.Close()

			// Send only the first few bytes of a message, then stall.
			go func() { _, _ = raw.Write([]byte{0x30, 0x0c, 0x02, 0x01}) }()
			assertDisconnectNotice(t, ldap.NewConn(raw), ldap.ResultUnavailable)
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{
						IdleTimeout: -1,
						ReadTimeout: -1,
					}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					_ = w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			ln := startServer(t, srv)
			raw := ln.dial(t)
			defer raw.Close()

			// DelRequest{Entry: "cn=a"} with ID 4.
			part1 := []byte{0x30, 0x09, 0x02, 0x01}
			part2 := []byte{0x04, 0x4a, 0x04, 'c', 'n', '=', 'a'}
			go func() {
				_, _ = raw.Write(part1)
				time.Sleep(time.Minute) // exceeds DefaultLimits.ReadTimeout
				_, _ = raw.Write(part2)
			}()

			resp := mustRead(t, ldap.NewConn(raw))
			if resp.ID != 4 {
				t.Fatalf("response ID = %d, want 4", resp.ID)
			}
		})
	})
}

func TestLimits_WriteTimeout(t *testing.T) {
	t.Parallel()

	t.Run("PositiveFailsWrite", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			writeErrCh := make(chan error, 1)
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{WriteTimeout: 5 * time.Second}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					writeErrCh <- w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			// Write a request, then never read the response so net.Pipe Write blocks.
			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})

			if err := <-writeErrCh; !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("WriteResponse() error = %v, want os.ErrDeadlineExceeded", err)
			}
		})
	})

	t.Run("NegativeDisables", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			writeErrCh := make(chan error, 1)
			srv := &ldap.Server{
				SessionLimits: func(*ldap.Session) ldap.Limits {
					return ldap.Limits{WriteTimeout: -1}
				},
				Handler: ldap.HandlerFunc(func(_ context.Context, w ldap.ResponseWriter, _ ldap.Message) {
					writeErrCh <- w.WriteResponse(&ldap.DelResponse{Code: ldap.ResultSuccess})
				}),
			}
			c := dialServer(t, startServer(t, srv))

			mustWrite(t, c, ldap.Message{ID: 1, Op: &ldap.DelRequest{Entry: "cn=x"}})
			// Stall reading longer than DefaultLimits.WriteTimeout.
			time.Sleep(time.Minute)
			mustRead(t, c)

			if err := <-writeErrCh; err != nil {
				t.Fatalf("WriteResponse() error = %v, want nil", err)
			}
		})
	})
}
