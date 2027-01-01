package client

import (
	"context"
	"errors"
	"math/rand"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/NetworkCommons/sig0lease/client/clienttest"
)

func TestRefreshDelay_WithinRFC9664S52Bounds(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	const lease = uint32(3600)
	minWant := time.Duration(lease) * time.Second * 80 / 100
	maxWant := minWant + time.Duration(lease)*time.Second*5/100

	for i := 0; i < 500; i++ {
		got := refreshDelay(rng, lease)
		if got < minWant || got > maxWant {
			t.Fatalf("refreshDelay(%d) = %v, want in [%v, %v]", lease, got, minWant, maxWant)
		}
	}
}

func TestRefreshDelay_ZeroLease(t *testing.T) {
	// A 0 (or near-0) granted lease must not drive Client.Run into a zero-delay
	// re-registration busy-loop: refreshDelay floors at minRefreshDelay instead of
	// returning 0.
	rng := rand.New(rand.NewSource(1))
	if got := refreshDelay(rng, 0); got != minRefreshDelay {
		t.Fatalf("refreshDelay(0) = %v, want %v (the floor)", got, minRefreshDelay)
	}
}

func TestInitialDelay_WithinZeroToThreeSecondsAndGranularity(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	subSecondSeen := false
	for i := 0; i < 500; i++ {
		got := initialDelay(rng)
		if got < 0 || got > 3000*time.Millisecond {
			t.Fatalf("initialDelay() = %v, want in [0, 3000ms]", got)
		}
		// RFC 9664 S4.2 requires a scheduling granularity of no more than 10 ms and an even
		// spread that does not land only on whole seconds.
		if got%time.Millisecond != 0 {
			t.Fatalf("initialDelay() = %v, want whole-millisecond granularity (<= 10ms)", got)
		}
		if got%time.Second != 0 {
			subSecondSeen = true
		}
	}
	if !subSecondSeen {
		t.Fatal("initialDelay() produced only whole-second multiples across 500 draws")
	}
}

// TestLifecycle_Run_BackoffDoublesOnConsecutiveFailuresThenResets pins the shape of Run's
// retry backoff when no lease is held yet: it starts at minRegisterRetryBackoff, doubles on
// each consecutive failure, and resets back to the minimum the moment a cycle succeeds -- so
// the steady-state refresh clock after a recovery is the normal S5.2 clock, not a leftover
// multi-minute backoff from the outage that just ended.
func TestLifecycle_Run_BackoffDoublesOnConsecutiveFailuresThenResets(t *testing.T) {
	granted := clienttest.Granted(30, 1209600)
	results := []error{errors.New("SERVFAIL"), errors.New("SERVFAIL"), nil}
	register := func(context.Context) (*dns.Msg, error) {
		err := results[0]
		results = results[1:]
		if err != nil {
			return nil, err
		}
		return granted, nil
	}

	var sleeps []time.Duration
	var gotErrs []error
	l := Lifecycle{
		RequestedLease: 3600,
		Rng:            rand.New(rand.NewSource(1)),
		Sleep: func(ctx context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			if len(sleeps) >= 4 { // initial delay + 2 backoffs + 1 post-success refresh sleep
				return context.Canceled
			}
			return nil
		},
		OnError: func(err error) { gotErrs = append(gotErrs, err) },
	}
	if err := l.Run(context.Background(), register); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Run to stop via Sleep/ctx cancellation, got: %v", err)
	}
	if len(gotErrs) != 2 {
		t.Fatalf("expected exactly 2 OnError calls (for the 2 failed cycles), got %d: %v", len(gotErrs), gotErrs)
	}
	if len(sleeps) != 4 {
		t.Fatalf("expected 4 sleeps (initial, 2 backoffs, 1 refresh), got %d: %v", len(sleeps), sleeps)
	}
	if sleeps[1] != minRegisterRetryBackoff {
		t.Fatalf("first retry backoff = %v, want %v (the floor)", sleeps[1], minRegisterRetryBackoff)
	}
	if sleeps[2] != minRegisterRetryBackoff*2 {
		t.Fatalf("second retry backoff = %v, want %v (doubled)", sleeps[2], minRegisterRetryBackoff*2)
	}
	wantRefreshMin := 30 * time.Second * 80 / 100
	if sleeps[3] < wantRefreshMin || sleeps[3] > 30*time.Second {
		t.Fatalf("post-success sleep = %v, want the granted 30s lease's refresh clock (the reset, not another backoff)", sleeps[3])
	}
}

// TestLifecycle_Run_RefreshRetriesUniformlyBeforeExpiryThenBacksOff verifies RFC 9664 S5.2's
// unacknowledged/failed refresh schedule: once a lease is granted and the refresh attempt at
// 80%-85% fails, Run retries 9 more times spaced uniformly across the remaining 15%-20%
// lease lifetime (all strictly before expiration), and only after expiration reverts to
// doubling Registration backoff.
func TestLifecycle_Run_RefreshRetriesUniformlyBeforeExpiryThenBacksOff(t *testing.T) {
	const leaseSec = uint32(300)
	leaseTotal := time.Duration(leaseSec) * time.Second
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

	call := 0
	register := func(context.Context) (*dns.Msg, error) {
		call++
		if call == 1 {
			return clienttest.Granted(leaseSec, 3600), nil
		}
		return nil, errors.New("timeout waiting for refresh response")
	}

	var sleeps []time.Duration
	var errs []error
	l := Lifecycle{
		RequestedLease: leaseSec,
		Rng:            rand.New(rand.NewSource(7)),
		Now:            func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			// sleeps[0] = initialDelay
			// sleeps[1] = refreshDelay (80%-85% of 300s)
			// sleeps[2..10] = 9 uniform pre-expiration refresh retries
			// sleeps[11] = remaining tail to expiration + minRegisterRetryBackoff (5s)
			// sleeps[12] = doubled post-expiration backoff (10s)
			if len(sleeps) >= 13 {
				return context.Canceled
			}
			return nil
		},
		OnError: func(err error) { errs = append(errs, err) },
	}

	if err := l.Run(context.Background(), register); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v, want context.Canceled", err)
	}
	if len(errs) != 11 {
		t.Fatalf("OnError called %d times, want 11 (initial refresh + 9 pre-expiry retries + 1 post-expiry registration)", len(errs))
	}

	refreshWait := sleeps[1]
	if refreshWait < 240*time.Second || refreshWait > 255*time.Second {
		t.Fatalf("refresh sleep = %v, want in [240s, 255s]", refreshWait)
	}

	remainingAtFirstFailure := leaseTotal - refreshWait
	wantStep := remainingAtFirstFailure / time.Duration(maxRefreshRetries+1)

	var preExpirySum time.Duration
	for i := 0; i < maxRefreshRetries; i++ {
		got := sleeps[2+i]
		diff := got - wantStep
		if diff < 0 {
			diff = -diff
		}
		if diff > time.Nanosecond {
			t.Fatalf("refresh retry %d sleep = %v, want uniform step %v (±1ns)", i+1, got, wantStep)
		}
		preExpirySum += got
	}
	if refreshWait+preExpirySum >= leaseTotal {
		t.Fatalf("9th refresh retry fired at %v into lease, must be strictly before %v expiry", refreshWait+preExpirySum, leaseTotal)
	}

	wantTransition := (leaseTotal - (refreshWait + preExpirySum)) + minRegisterRetryBackoff
	if sleeps[11] != wantTransition {
		t.Fatalf("post-9th-retry transition sleep = %v, want %v (remaining tail to expiry + %v)", sleeps[11], wantTransition, minRegisterRetryBackoff)
	}
	if sleeps[12] != 2*minRegisterRetryBackoff {
		t.Fatalf("second post-expiry registration backoff = %v, want %v", sleeps[12], 2*minRegisterRetryBackoff)
	}
}

// TestLifecycle_Run_RefreshRecoveryResetsSchedule verifies that when one of the 9 pre-expiry
// refresh retries succeeds, Run immediately resumes normal 80%-85% refresh scheduling on the
// newly granted lease and replenishes the 9-retry budget for future refresh cycles.
func TestLifecycle_Run_RefreshRecoveryResetsSchedule(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	outcomes := []*dns.Msg{
		clienttest.Granted(100, 3600), // initial registration succeeds (100s)
		nil,                           // refresh attempt fails
		nil,                           // retry 1 fails
		clienttest.Granted(200, 3600), // retry 2 succeeds with new 200s lease
	}
	idx := 0
	var registered int
	register := func(context.Context) (*dns.Msg, error) {
		m := outcomes[idx]
		idx++
		if m == nil {
			return nil, errors.New("transient packet drop")
		}
		return m, nil
	}

	var sleeps []time.Duration
	l := Lifecycle{
		RequestedLease: 100,
		Rng:            rand.New(rand.NewSource(3)),
		Now:            func() time.Time { return now },
		OnRegistered:   func(*dns.Msg) { registered++ },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			if len(sleeps) >= 5 { // initial + refresh(100s) + retry1 + retry2 + refresh(200s)
				return context.Canceled
			}
			return nil
		},
	}

	if err := l.Run(context.Background(), register); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v, want context.Canceled", err)
	}
	if registered != 2 {
		t.Fatalf("OnRegistered count = %d, want 2", registered)
	}
	wantStep := (100*time.Second - sleeps[1]) / 10
	for i, got := range []time.Duration{sleeps[2], sleeps[3]} {
		if d := got - wantStep; d < -time.Nanosecond || d > time.Nanosecond {
			t.Fatalf("retry %d sleep = %v, want %v", i+1, got, wantStep)
		}
	}
	if sleeps[4] < 160*time.Second || sleeps[4] > 170*time.Second {
		t.Fatalf("post-recovery refresh sleep = %v, want 80%%-85%% of newly granted 200s lease ([160s, 170s])", sleeps[4])
	}
}

// TestLifecycle_Run_SlowRefreshPastExpirySkipsPreExpiryRetries ensures that if a refresh
// attempt blocks on network I/O until after the lease has already expired, Run does not issue
// stale pre-expiry retries and instead transitions straight to Registration backoff.
func TestLifecycle_Run_SlowRefreshPastExpirySkipsPreExpiryRetries(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	call := 0
	register := func(context.Context) (*dns.Msg, error) {
		call++
		if call == 1 {
			return clienttest.Granted(30, 3600), nil
		}
		// Simulate a hung transport timeout that outlasts the remaining 4.5s-6s of the 30s lease.
		now = now.Add(10 * time.Second)
		return nil, errors.New("i/o timeout after lease expired")
	}

	var sleeps []time.Duration
	l := Lifecycle{
		RequestedLease: 30,
		Rng:            rand.New(rand.NewSource(11)),
		Now:            func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			if len(sleeps) >= 4 { // initial + refresh + 5s backoff + 10s backoff
				return context.Canceled
			}
			return nil
		},
	}

	if err := l.Run(context.Background(), register); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v, want context.Canceled", err)
	}
	if sleeps[2] != minRegisterRetryBackoff || sleeps[3] != 2*minRegisterRetryBackoff {
		t.Fatalf("post-expiry sleeps = %v, want [%v, %v]", sleeps[2:], minRegisterRetryBackoff, 2*minRegisterRetryBackoff)
	}
}

// TestLifecycle_Run_SlowGrantAnchorsExpiryToSendTime checks that when a registration or
// refresh takes significant round-trip time (e.g. 8s on a 30s lease), Run measures the
// remaining lease from when the request was sent (RFC 9664 S5.2), so the refresh and all 9
// pre-expiration retries still fire strictly before tAttempt + 30s.
func TestLifecycle_Run_SlowGrantAnchorsExpiryToSendTime(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	var tFirstSend time.Time
	var attemptTimes []time.Time

	call := 0
	register := func(context.Context) (*dns.Msg, error) {
		call++
		attemptTimes = append(attemptTimes, now)
		if call == 1 {
			tFirstSend = now
			// Simulate an 8-second TCP/DoH handshake + authoritative round-trip on a 30s lease.
			now = now.Add(8 * time.Second)
			return clienttest.Granted(30, 3600), nil
		}
		return nil, errors.New("refresh dropped")
	}

	var sleeps []time.Duration
	l := Lifecycle{
		RequestedLease: 30,
		Rng:            rand.New(rand.NewSource(5)),
		Now:            func() time.Time { return now },
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			now = now.Add(d)
			// sleeps[0] = initialDelay
			// sleeps[1] = clamped refresh wait (17.5s, firing at tFirstSend + 25.5s = 85%)
			// sleeps[2..10] = 9 pre-expiration retries inside (tFirstSend+25.5s, tFirstSend+30s)
			// sleeps[11] = remaining tail + 5s post-expiration backoff
			if len(sleeps) >= 12 {
				return context.Canceled
			}
			return nil
		},
	}

	if err := l.Run(context.Background(), register); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() = %v, want context.Canceled", err)
	}
	// attemptTimes[0] is initial registration; attemptTimes[1] is refresh; attemptTimes[2..10] are the 9 pre-expiry retries.
	if len(attemptTimes) != 11 {
		t.Fatalf("expected 11 attempts before post-expiry sleep canceled, got %d", len(attemptTimes))
	}
	serverExpiry := tFirstSend.Add(30 * time.Second)
	for i := 1; i <= 10; i++ {
		if !attemptTimes[i].Before(serverExpiry) {
			t.Fatalf("pre-expiry attempt %d fired at +%v, NOT strictly before server expiry (+30s)",
				i, attemptTimes[i].Sub(tFirstSend))
		}
	}
}
