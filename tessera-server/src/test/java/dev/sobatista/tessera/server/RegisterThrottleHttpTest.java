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

/** F-3492 adversary finding: {@code /v1/register} ran a full PBKDF2 derivation under the directory's single lock
 * for every brand-new user id, with no throttle at all — a flood of fresh ids could hammer that lock exactly like
 * the login flood the per-address throttle was built to stop, just by rotating the id each time. This proves
 * registration is capped the same way login is. */
class RegisterThrottleHttpTest {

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
  void aFloodOfBrandNewUserIdsIsThrottledPerAddress() {
    for (int i = 0; i < 10; i++) {
      String userId = "flood-" + i;
      directory.register(userId, "a flood of fresh user ids".toCharArray(), Identity.generate(userId).publicIdentity());
    }
    // The 11th registration from the same address, yet another never-seen id, is throttled before it ever reaches
    // the directory's PBKDF2 derivation (previously unthrottled: adversary's registerFloodIsNeverThrottled).
    DirectoryException throttled = assertThrows(DirectoryException.class,
        () -> directory.register("flood-10", "a flood of fresh user ids".toCharArray(),
            Identity.generate("flood-10").publicIdentity()));
    assertEquals(DirectoryException.Reason.RATE_LIMITED, throttled.reason());
  }

  @Test
  void aHandfulOfRealSignUpsIsNeverMistakenForAFlood() {
    for (int i = 0; i < 3; i++) {
      String userId = "real-" + i;
      directory.register(userId, "a perfectly normal password".toCharArray(), Identity.generate(userId).publicIdentity());
    }
  }
}
