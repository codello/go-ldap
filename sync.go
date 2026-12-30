package ldap

import (
	"context"
	"sync"
)

// waitCounter counts active operations and broadcasts on a channel when the
// count returns to zero. waitCounter is not inherently safe for concurrent use,
// callers must synchronize access.
type waitCounter struct {
	n     int
	empty chan struct{}
}

// add increments the active count.
func (c *waitCounter) add() {
	c.n++
}

// done decrements the active count, wakes waiters if it reaches zero, and
// reports whether the counter is now empty.
func (c *waitCounter) done() bool {
	c.n--
	if c.n == 0 && c.empty != nil {
		close(c.empty)
		c.empty = nil
	}
	return c.n == 0
}

// isEmpty reports whether the active count is zero.
func (c *waitCounter) isEmpty() bool {
	return c.n == 0
}

// doneChan returns a channel that closes when the active count reaches zero,
// or nil if the counter is already empty.
func (c *waitCounter) doneChan() <-chan struct{} {
	if c.n == 0 {
		return nil
	}
	if c.empty == nil {
		c.empty = make(chan struct{})
	}
	return c.empty
}

// contextLock is a mutual exclusion lock whose blocking acquisition can be
// canceled by context cancellation.
type contextLock chan struct{}

func newContextLock() contextLock {
	l := make(contextLock, 1)
	l <- struct{}{}
	return l
}

// lock acquires l, or returns ctx.Err() or context.Cause(done) if either
// context finishes first.
func (l contextLock) lock(ctx, done context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := context.Cause(done); err != nil {
		return err
	}
	select {
	case <-l:
		return nil
	default:
	}
	return waitContext(ctx, done, l)
}

// tryLock attempts to acquire l without blocking.
func (l contextLock) tryLock() bool {
	select {
	case <-l:
		return true
	default:
		return false
	}
}

// unlock releases l. It panics if l is not locked.
func (l contextLock) unlock() {
	select {
	case l <- struct{}{}:
	default:
		panic("ldap: unlock of unlocked contextLock")
	}
}

// contextCond is a condition variable like [sync.Cond] whose wait can be
// canceled by context.
type contextCond struct {
	L  sync.Locker
	mu sync.Mutex
	ch chan struct{} // lazily created, closed and cleared on broadcast
}

// wait works like [sync.Cond.Wait].
func (c *contextCond) wait() {
	ch := c.waitChan()
	c.L.Unlock()
	<-ch
	c.L.Lock()
}

// waitContext works like [sync.Cond.Wait] but accepts contexts for
// cancellation. It returns ctx.Err() if ctx finishes, or context.Cause(done)
// if done finishes.
func (c *contextCond) waitContext(ctx, done context.Context) error {
	ch := c.waitChan()
	c.L.Unlock()
	err := waitContext(ctx, done, ch)
	c.L.Lock()
	return err
}

func (c *contextCond) waitChan() <-chan struct{} {
	c.mu.Lock()
	if c.ch == nil {
		c.ch = make(chan struct{})
	}
	ch := c.ch
	c.mu.Unlock()
	return ch
}

// broadcast works like [sync.Cond.Broadcast].
func (c *contextCond) broadcast() {
	c.mu.Lock()
	if c.ch != nil {
		close(c.ch)
		c.ch = nil
	}
	c.mu.Unlock()
}

// waitContext waits until ch receives or closes, or until ctx or done finishes.
// It returns ctx.Err() if ctx finishes, or context.Cause(done) if done
// finishes.
func waitContext(ctx, done context.Context, ch <-chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-done.Done():
		return context.Cause(done)
	}
}
