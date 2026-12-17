package dev.sobatista.tessera.server;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A per-key token bucket, used by {@link TesseraServer} to cap how often it will even call into the directory
 * (and so run a PBKDF2 derivation under its global lock) for one client address.
 *
 * <p>Keyed on the caller's network address, never on anything the request body names: a login request's user id is
 * attacker-controlled and often public (album invites, the {@code publicIdentity} lookup), so throttling by user id
 * would let an unauthenticated attacker lock any real account out of login forever, at the cost of nothing but
 * sending wrong passwords. Throttling by address instead makes the flood cost the attacker their own budget, and
 * rotating the user id named in the request — the other half of that same attack — buys nothing, because the bucket
 * doesn't look at it (F-3492 review).
 *
 * <p>A token bucket refills continuously rather than resetting on a fixed clock boundary, so (unlike a fixed window)
 * it never lets two full bursts through back to back across a window edge.
 */
final class AddressThrottle {

  private final double capacity;
  private final Duration refillWindow;
  private final Clock clock;
  private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

  AddressThrottle(int capacity, Duration refillWindow, Clock clock) {
    this.capacity = capacity;
    this.refillWindow = refillWindow;
    this.clock = clock;
  }

  private static final class Bucket {
    double tokens;
    Instant updated;

    Bucket(double tokens, Instant updated) {
      this.tokens = tokens;
      this.updated = updated;
    }
  }

  /** True and spends a token if {@code key} has one to spare; false (bucket left untouched) if it is out. */
  boolean tryConsume(String key) {
    Instant now = clock.instant();
    Bucket bucket = buckets.computeIfAbsent(key, k -> new Bucket(capacity, now));
    synchronized (bucket) {
      double elapsedWindows = Duration.between(bucket.updated, now).toNanos() / (double) refillWindow.toNanos();
      double refilled = Math.min(capacity, bucket.tokens + elapsedWindows * capacity);
      bucket.updated = now;
      if (refilled < 1.0) {
        bucket.tokens = refilled;
        return false;
      }
      bucket.tokens = refilled - 1.0;
      return true;
    }
  }

  /** Drops buckets that would be back to full by now, so addresses nobody has called from in a while don't pile up
   * forever. A bucket's stored token count is only ever updated lazily, on its own next {@link #tryConsume}, so
   * this recomputes the refill the same way {@link #tryConsume} does rather than trusting the stored value. */
  void purgeIdle() {
    Instant now = clock.instant();
    buckets.values().removeIf(b -> {
      synchronized (b) {
        double elapsedWindows = Duration.between(b.updated, now).toNanos() / (double) refillWindow.toNanos();
        return b.tokens + elapsedWindows * capacity >= capacity;
      }
    });
  }
}
