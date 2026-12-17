package dev.sobatista.tessera.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import dev.sobatista.tessera.core.crypto.Identity;
import dev.sobatista.tessera.core.directory.Directory;
import dev.sobatista.tessera.core.directory.DirectoryException;
import java.net.URI;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Login throttling as the directory's real attacker sees it: over HTTP, with no knowledge of user ids. */
class LoginThrottleHttpTest {

  private TesseraServer server;
  private Directory directory;

  @BeforeEach
  void start() throws Exception {
    server = new TesseraServer(DirectoryService.forTests(), 0).start();
    directory = new HttpDirectory(URI.create("http://127.0.0.1:" + server.port()));
  }

  @AfterEach
  void stop() {
    server.close();
  }

  @Test
  void rotatingTheUserIdBuysNoFreshThrottleBudget() {
    // Ten attempts, each a brand new, never-seen user id: every one still reaches the directory (UNAUTHENTICATED,
    // not RATE_LIMITED) because they're all within this one client address's budget.
    for (int i = 0; i < 10; i++) {
      final int attempt = i;
      DirectoryException e = assertThrows(DirectoryException.class,
          () -> directory.login("nobody-" + attempt, "whatever password".toCharArray()));
      assertEquals(DirectoryException.Reason.UNAUTHENTICATED, e.reason());
    }
    // The 11th attempt, with yet another never-seen id, is throttled anyway: the bucket is keyed on the address,
    // not on the id the request names, so inventing a new one buys nothing (F-3492 adversary finding).
    DirectoryException throttled = assertThrows(DirectoryException.class,
        () -> directory.login("nobody-10", "whatever password".toCharArray()));
    assertEquals(DirectoryException.Reason.RATE_LIMITED, throttled.reason());
  }

  @Test
  void aRealAccountLogsInNormallyWellUnderTheCap() {
    directory.register("alice", "correct horse battery".toCharArray(), Identity.generate("alice").publicIdentity());
    // A handful of real logins, nowhere near the per-minute cap, must never be mistaken for a flood.
    for (int i = 0; i < 3; i++) {
      directory.login("alice", "correct horse battery".toCharArray());
    }
  }
}
