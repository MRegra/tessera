package dev.sobatista.tessera.server;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.sobatista.tessera.core.crypto.Identity;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * F-3492 adversary finding ({@code oneAttackerLocksEveryUserOutOfLogin}): {@link TesseraServer} only listens on
 * 127.0.0.1, and SECURITY.md/SPEC.md tell operators to put it behind a reverse proxy — so every request's socket
 * address is the proxy's, not the real client's, and the per-address login throttle collapses into one bucket
 * shared by every client behind that hop. One attacker with no credentials could then send wrong-password logins
 * and rate-limit every account, costing nothing but their own address's budget.
 *
 * <p>{@code trustForwardedFor} is the documented opt-in fix (see the {@link TesseraServer} class javadoc and
 * SECURITY.md): the operator configures their reverse proxy to set {@code X-Forwarded-For} to the address it
 * actually accepted the connection from — never appending to whatever the client sent — and the server trusts that
 * header as the real per-client key instead of the proxy's own socket address. This test plays the role of that
 * proxy, issuing raw HTTP requests with the header set directly, and proves the attack no longer works once it is
 * configured as documented.
 */
class TrustedProxyThrottleTest {

  private TesseraServer server;
  private URI base;
  private final HttpClient http = HttpClient.newHttpClient();
  private final ObjectMapper json = new ObjectMapper();

  @BeforeEach
  void start() throws Exception {
    server = new TesseraServer(DirectoryService.forTests(), 0, true).start();
    base = URI.create("http://127.0.0.1:" + server.port());
    new HttpDirectory(base).register("alice", "alice's own long password".toCharArray(),
        Identity.generate("alice").publicIdentity());
    new HttpDirectory(base).register("bob", "bob's very own password!".toCharArray(),
        Identity.generate("bob").publicIdentity());
  }

  @AfterEach
  void stop() {
    server.close();
  }

  @Test
  void oneAttackerFloodingOneAddressNeverBlocksADifferentAddresssCorrectLogin() throws Exception {
    // The attacker, from their own (proxy-reported) address, burns their whole per-minute budget on wrong
    // passwords for accounts that don't even exist — exactly the adversary's oneAttackerLocksEveryUserOutOfLogin.
    for (int i = 0; i < 10; i++) {
      assertEquals(401, login("10.0.0.9", "nobody-" + i, "wrong password").statusCode());
    }
    assertEquals(429, login("10.0.0.9", "nobody-10", "wrong password").statusCode());

    // alice and bob, behind the same proxy but reported at their own addresses, still log in fine: the attacker's
    // flood spent only its own address's budget, not one shared by every client behind the proxy.
    assertEquals(200, login("10.0.0.5", "alice", "alice's own long password").statusCode());
    assertEquals(200, login("10.0.0.6", "bob", "bob's very own password!").statusCode());
  }

  @Test
  void clientCannotPickItsThrottleKeyThroughAnAppendingProxy() throws Exception {
    // nginx's default $proxy_add_x_forwarded_for appends the real address after whatever the client sent. The
    // attacker rotates a spoofed left-hand entry on every request; the proxy-written rightmost entry stays the
    // same, so the flood still lands in one budget and is cut off after 10 attempts.
    for (int i = 0; i < 10; i++) {
      assertEquals(401, login("198.51.100." + i + ", 10.0.0.9", "nobody-" + i, "wrong password").statusCode());
    }
    assertEquals(429, login("198.51.100.77, 10.0.0.9", "nobody-10", "wrong password").statusCode());

    // and spoofing a victim's address on the left does not spend the victim's budget
    assertEquals(200, login("10.0.0.9, 10.0.0.5", "alice", "alice's own long password").statusCode());
  }

  private HttpResponse<String> login(String forwardedFor, String userId, String password) throws Exception {
    String body = json.writeValueAsString(new Wire.LoginRequest(userId, password));
    HttpRequest request = HttpRequest.newBuilder(base.resolve("/v1/login"))
        .header("Content-Type", "application/json")
        .header("X-Forwarded-For", forwardedFor)
        .POST(HttpRequest.BodyPublishers.ofString(body))
        .build();
    return http.send(request, HttpResponse.BodyHandlers.ofString());
  }
}
