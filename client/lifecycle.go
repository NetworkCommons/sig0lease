package client

import (
	"context"
	"math/rand"
	"time"

	"codeberg.org/miekg/dns"
)

// Lifecycle is what keeps a requester's registration alive (Run): the lease it asks for, and
// how it waits and reports.
type Lifecycle struct {
	// RequestedLease is the refresh clock's lease when a response grants none (GrantedLease).
	RequestedLease uint32
	// Rng jitters the delays; it must not be shared across goroutines (see refreshDelay).
	Rng *rand.Rand
	// Sleep waits d, or until ctx ends (SleepContext).
	Sleep func(ctx context.Context, d time.Duration) error
	// Now returns the current time for measuring elapsed request I/O against an active lease's
	// remaining lifetime; nil defaults to time.Now.
	Now func() time.Time
	// OnError, if set, is called with every error a registration cycle hits. Run itself never
	// stops because of one, so this is the caller's only hook for surfacing those failures as
	// they happen.
	OnError func(error)
	// OnRegistered, if set, is called with the registrar's response after every successful
	// registration cycle, the first and each refresh alike: Run's success-path counterpart to
	// OnError.
	OnRegistered func(resp *dns.Msg)
}

// minRegisterRetryBackoff/maxRegisterRetryBackoff bound Run's retry-on-error backoff when no
// unexpired lease is held (an initial Registration Request, or a Refresh Request whose lease
// has expired per RFC 9664 S5.2): it starts at minRegisterRetryBackoff, doubles after every
// consecutive failure up to maxRegisterRetryBackoff, and resets to minRegisterRetryBackoff
// after any success.
const (
	minRegisterRetryBackoff = 5 * time.Second
	maxRegisterRetryBackoff = 5 * time.Minute
)

// RFC 9664 S4.2 / S5.2 timing parameters.
const (
	// initialDelayMax and initialDelayStep implement RFC 9664 S4.2's initial transmission
	// delay: 0-3000 ms at a scheduling granularity of no more than 10 ms (1 ms steps).
	initialDelayMax  = 3000 * time.Millisecond
	initialDelayStep = time.Millisecond

	// maxRefreshRetries is the number of pre-expiration retry attempts RFC 9664 S5.2
	// describes for an unacknowledged/failed Refresh Request, spaced uniformly across the
	// remaining 15%-20% lease lifetime before the records expire.
	maxRefreshRetries = 9

	// minRefreshRetryDelay prevents sub-millisecond busy-looping if a caller or test runs
	// against a degenerate sub-second remaining lease window.
	minRefreshRetryDelay = 50 * time.Millisecond
)

// Run keeps a registration alive:
//  1. An initial 0-3000 ms random delay (RFC 9664 S4.2, <=10 ms granularity), then register.
//  2. Once registered, sleep for RFC 9664 S5.2's refresh time limit (80% of the granted lease
//     plus a 0%-5% random offset), anchored against request send time so slow multi-second
//     round-trips never push refreshes or retries past the server's expiration clock, then
//     refresh -- restating the full registration every time (RFC 9664 S5.1, RFC 9665 S3.2).
//  3. If a Refresh Request fails while lease lifetime remains, retry up to maxRefreshRetries
//     (9) more times spaced uniformly across the remaining time until the records expire
//     (RFC 9664 S5.2). Once the lease expiration time passes without recovery, the request
//     turns back into a Registration Request using exponential backoff
//     (minRegisterRetryBackoff up to maxRegisterRetryBackoff), just like initial registration
//     failures.
//
// Run blocks until ctx is canceled (Sleep returning ctx.Err()), the only thing that stops it.
func (l Lifecycle) Run(ctx context.Context, register func(context.Context) (*dns.Msg, error)) error {
	rng := l.Rng
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	sleepFn := l.Sleep
	if sleepFn == nil {
		sleepFn = SleepContext
	}
	nowFn := l.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	var (
		hasLease       bool
		leaseRemaining time.Duration
		refreshRetries int
	)

	// sleepAndAdvance waits d via sleepFn and deducts at least d (or actual wall-clock time
	// if greater) from any active lease's remaining lifetime, so both real timers and instant
	// test Sleep doubles advance the lease window identically.
	sleepAndAdvance := func(d time.Duration) error {
		t0 := nowFn()
		err := sleepFn(ctx, d)
		if hasLease {
			elapsed := nowFn().Sub(t0)
			if d > elapsed {
				elapsed = d
			}
			if elapsed >= leaseRemaining {
				leaseRemaining = 0
			} else {
				leaseRemaining -= elapsed
			}
		}
		return err
	}

	if err := sleepAndAdvance(initialDelay(rng)); err != nil {
		return err
	}

	backoff := minRegisterRetryBackoff
	for {
		tAttempt := nowFn()
		resp, err := register(ctx)
		attemptElapsed := nowFn().Sub(tAttempt)
		if attemptElapsed < 0 {
			attemptElapsed = 0
		}
		if hasLease && attemptElapsed > 0 {
			if attemptElapsed >= leaseRemaining {
				leaseRemaining = 0
			} else {
				leaseRemaining -= attemptElapsed
			}
		}

		if err != nil {
			if l.OnError != nil {
				l.OnError(err)
			}

			if hasLease {
				if retryDelay, ok := nextRefreshRetryDelay(leaseRemaining, refreshRetries); ok {
					refreshRetries--
					if sleepErr := sleepAndAdvance(retryDelay); sleepErr != nil {
						return sleepErr
					}
					continue
				}
				// Either all 9 pre-expiration refresh retries failed or the lease already
				// expired during the attempt: wait past any remaining pre-expiration sliver
				// and revert to Registration exponential backoff (RFC 9664 S5.2 -> S6).
				tail := leaseRemaining
				hasLease = false
				leaseRemaining = 0
				refreshRetries = 0
				backoff = minRegisterRetryBackoff
				if sleepErr := sleepAndAdvance(tail + backoff); sleepErr != nil {
					return sleepErr
				}
				if backoff *= 2; backoff > maxRegisterRetryBackoff {
					backoff = maxRegisterRetryBackoff
				}
				continue
			}

			if sleepErr := sleepAndAdvance(backoff); sleepErr != nil {
				return sleepErr
			}
			if backoff *= 2; backoff > maxRegisterRetryBackoff {
				backoff = maxRegisterRetryBackoff
			}
			continue
		}

		backoff = minRegisterRetryBackoff

		if l.OnRegistered != nil {
			l.OnRegistered(resp)
		}

		lease, _, ok := GrantedLease(resp)
		if !ok {
			lease = l.RequestedLease
		}

		leaseDuration := time.Duration(lease) * time.Second
		wait := refreshDelay(rng, lease)
		if lease == 0 {
			hasLease = false
			leaseRemaining = 0
			refreshRetries = 0
		} else if attemptElapsed >= leaseDuration {
			// The round-trip itself consumed the entire granted lease lifetime; refresh
			// almost immediately without claiming an active pre-expiration window.
			hasLease = false
			leaseRemaining = 0
			refreshRetries = 0
			wait = minRefreshRetryDelay
		} else {
			// Measure remaining lease time from tAttempt (before the request went on the
			// wire), and cap wait so at least the 15% retry window remains if a slow
			// round-trip already consumed part of the lease.
			hasLease = true
			leaseRemaining = leaseDuration - attemptElapsed
			refreshRetries = maxRefreshRetries
			if maxWait := leaseRemaining - leaseDuration*15/100; wait > maxWait {
				wait = max(minRefreshRetryDelay, maxWait)
			}
		}

		if err := sleepAndAdvance(wait); err != nil {
			return err
		}
	}
}

// nextRefreshRetryDelay returns the delay before the next pre-expiration refresh retry when
// remaining lease time and retry budget permit one. Dividing remaining by (retriesLeft + 1)
// spaces all maxRefreshRetries (9) retries at equal intervals strictly inside
// (firstFailedRefresh, leaseExpiration), while adapting if an earlier attempt consumed real
// socket-timeout I/O time.
func nextRefreshRetryDelay(remaining time.Duration, retriesLeft int) (time.Duration, bool) {
	if retriesLeft <= 0 || remaining <= minRefreshRetryDelay {
		return 0, false
	}
	d := remaining / time.Duration(retriesLeft+1)
	if d < minRefreshRetryDelay {
		d = minRefreshRetryDelay
	}
	if d >= remaining {
		return 0, false
	}
	return d, true
}

// SleepContext is context.Context.Done()-aware time.Sleep: it returns ctx.Err() if ctx is
// canceled before d elapses, nil once d elapses normally.
func SleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// minRefreshDelay floors refreshDelay's result so a registrar that grants (or a response
// that is misparsed as) a near-zero LEASE cannot drive Run into a tight re-registration
// busy-loop -- 80% of a 0-second lease is 0, with no jitter to save it.
const minRefreshDelay = 1 * time.Second

// refreshDelay implements RFC 9664 S5.2's baseline refresh clock (a MUST, reused by SRP):
// 80% of the granted lease, plus a uniform 0%-5% random offset. rng must not be shared
// across goroutines -- each requester gets its own, never a shared package-level one.
func refreshDelay(rng *rand.Rand, leaseSeconds uint32) time.Duration {
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	lease := time.Duration(leaseSeconds) * time.Second
	base := lease * 80 / 100
	var jitter time.Duration
	if maxJitter := lease * 5 / 100; maxJitter > 0 {
		jitter = time.Duration(rng.Int63n(int64(maxJitter) + 1))
	}
	d := base + jitter
	if d < minRefreshDelay {
		d = minRefreshDelay
	}
	return d
}

// initialDelay returns RFC 9664 S4.2's initial registration random delay: uniformly chosen
// across 0-3000 ms inclusive at 1 ms granularity (no more than 10 ms), applied once on
// startup before the first Registration Request.
func initialDelay(rng *rand.Rand) time.Duration {
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	steps := int(initialDelayMax/initialDelayStep) + 1
	return time.Duration(rng.Intn(steps)) * initialDelayStep
}
