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

// unlock releases l.
func (l contextLock) unlock() {
	l <- struct{}{}
}

// contextRWLock is a reader/writer lock whose blocking acquisitions can be
// canceled by context cancellation. Writers block new readers while draining
// active ones.
type contextRWLock struct {
	mu      sync.Mutex
	readers waitCounter
	writer  chan struct{} // non-nil while a writer holds or is acquiring the lock
}

// waitWriterLocked waits until no writer is active and checks that neither ctx
// nor done is finished. Callers must hold l.mu.
func (l *contextRWLock) waitWriterLocked(ctx, done context.Context) error {
	for l.writer != nil && done.Err() == nil {
		ch := l.writer
		l.mu.Unlock()
		err := waitContext(ctx, done, ch)
		l.mu.Lock()
		if err != nil {
			return err
		}
	}
	if done.Err() != nil {
		return context.Cause(done)
	}
	return ctx.Err()
}

// rLock acquires a shared lock, or returns ctx.Err() or context.Cause(done) if
// either context finishes first.
func (l *contextRWLock) rLock(ctx, done context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.waitWriterLocked(ctx, done); err != nil {
		return err
	}
	l.readers.add()
	return nil
}

// rUnlock releases a shared lock.
func (l *contextRWLock) rUnlock() {
	l.mu.Lock()
	l.readers.done()
	l.mu.Unlock()
}

// lock acquires an exclusive lock, or returns ctx.Err() or context.Cause(done)
// if either context finishes first.
func (l *contextRWLock) lock(ctx, done context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.waitWriterLocked(ctx, done); err != nil {
		return err
	}

	l.writer = make(chan struct{})

	for !l.readers.isEmpty() && done.Err() == nil {
		ch := l.readers.doneChan()
		l.mu.Unlock()
		err := waitContext(ctx, done, ch)
		l.mu.Lock()
		if err != nil {
			l.unlockLocked()
			return err
		}
	}
	if done.Err() != nil {
		l.unlockLocked()
		return context.Cause(done)
	}
	return nil
}

// unlock releases an exclusive lock.
func (l *contextRWLock) unlock() {
	l.mu.Lock()
	l.unlockLocked()
	l.mu.Unlock()
}

func (l *contextRWLock) unlockLocked() {
	if l.writer == nil {
		return
	}
	close(l.writer)
	l.writer = nil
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
