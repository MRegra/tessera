package dev.sobatista.tessera.server;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class AddressThrottleTest {

  @Test
  void capsAttemptsPerKeyAndLeavesOtherKeysAlone() {
    MutableClock clock = new MutableClock();
    AddressThrottle throttle = new AddressThrottle(10, Duration.ofMinutes(1), clock);
    for (int i = 0; i < 10; i++) {
      assertTrue(throttle.tryConsume("1.2.3.4"));
    }
    assertFalse(throttle.tryConsume("1.2.3.4")); // 11th from the same address in the window: throttled
    // a different address (what a real client gets, not what the login request names) is unaffected
    assertTrue(throttle.tryConsume("5.6.7.8"));
  }

  @Test
  void namingADifferentUserIdDoesNotResetTheBucket() {
    // The bucket is keyed purely on the caller's address; there is no user-id parameter at all, so a flood that
    // rotates the user id named in each login request (F-3492 adversary finding: "rotating user ids bypasses the
    // throttle") cannot get a fresh budget by doing so - every call from one address shares one bucket.
    MutableClock clock = new MutableClock();
    AddressThrottle throttle = new AddressThrottle(10, Duration.ofMinutes(1), clock);
    for (int i = 0; i < 10; i++) {
      assertTrue(throttle.tryConsume("9.9.9.9"));
    }
    assertFalse(throttle.tryConsume("9.9.9.9"));
  }

  @Test
  void refillsContinuouslyRatherThanInOneBurstAtAWindowBoundary() {
    MutableClock clock = new MutableClock();
    AddressThrottle throttle = new AddressThrottle(10, Duration.ofMinutes(1), clock);
    for (int i = 0; i < 10; i++) {
      assertTrue(throttle.tryConsume("1.2.3.4"));
    }
    assertFalse(throttle.tryConsume("1.2.3.4"));
    clock.advance(Duration.ofSeconds(30)); // half the window: about half the bucket refills, not all of it
    for (int i = 0; i < 5; i++) {
      assertTrue(throttle.tryConsume("1.2.3.4"));
    }
    assertFalse(throttle.tryConsume("1.2.3.4"));
    clock.advance(Duration.ofSeconds(61)); // a full window (plus a second's margin) since the bucket last emptied
    for (int i = 0; i < 10; i++) {
      assertTrue(throttle.tryConsume("1.2.3.4"));
    }
    assertFalse(throttle.tryConsume("1.2.3.4"));
  }

  @Test
  void purgeIdleDropsOnlyFullyRefilledUntouchedBuckets() {
    MutableClock clock = new MutableClock();
    AddressThrottle throttle = new AddressThrottle(10, Duration.ofMinutes(1), clock);
    assertTrue(throttle.tryConsume("1.2.3.4")); // not full: a purge now must not drop it
    throttle.purgeIdle();
    assertFalse(allowsTenMore(throttle, "1.2.3.4")); // 9 left, not 10: proves the bucket survived the purge
    clock.advance(Duration.ofMinutes(2)); // fully refilled and idle for a whole window
    throttle.purgeIdle();
    assertTrue(allowsTenMore(throttle, "1.2.3.4")); // purged and recreated fresh: a full 10 available again
  }

  private static boolean allowsTenMore(AddressThrottle throttle, String key) {
    boolean[] results = new boolean[10];
    for (int i = 0; i < 10; i++) {
      results[i] = throttle.tryConsume(key);
    }
    boolean allTen = true;
    for (boolean r : results) {
      allTen &= r;
    }
    return allTen;
  }

  private static final class MutableClock extends Clock {
    private Instant now = Instant.parse("2026-10-11T12:00:00Z");

    void advance(Duration d) {
      now = now.plus(d);
    }

    @Override
    public ZoneOffset getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(java.time.ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }
}
