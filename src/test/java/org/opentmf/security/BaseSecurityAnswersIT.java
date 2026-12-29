package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.opentmf.security.util.SecurityMeters.REFUSED;
import static org.opentmf.security.util.SecurityMeters.moved;
import static org.opentmf.security.util.SecurityMeters.snapshot;

import io.micrometer.core.instrument.MeterRegistry;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.RawHttp;
import org.opentmf.security.util.TestIssuer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * The refusals as they stand on the wire: status line, every header, every byte of the body,
 * against {@code src/test/resources/answers}, recorded with release 3.4.0. Only the {@code Date}
 * header is left out, and line ends are normalized. What a run received is written to
 * {@code target/answers}.
 */
abstract class BaseSecurityAnswersIT {

  /** Fixed, because Spring Security quotes a token's expiry in the answer. */
  private static final Instant LONG_AGO = Instant.parse("2025-01-01T00:00:00Z");

  @LocalServerPort int serverPort;
  @Autowired MeterRegistry registry;

  abstract TestIssuer issuer();

  abstract String recording();

  abstract String contextPath();

  @Test
  void everyRefusal_isAnsweredAsBefore_byteForByte() throws IOException {
    Map<String, String> requests = new LinkedHashMap<>();
    requests.put("no token", null);
    requests.put("malformed header", "Bearer not!a!token");
    requests.put("not a token", "Bearer abc");
    requests.put("run out", "Bearer " + issuer().mint(claims -> claims
        .issueTime(Date.from(LONG_AGO.minusSeconds(60))).expirationTime(Date.from(LONG_AGO))));
    requests.put("wrong audience", "Bearer " + issuer().mint(claims -> claims.audience("else")));
    requests.put("unknown issuer", "Bearer " + issuer().mintWithIssuer("https://other.test",
        claims -> claims.audience("api")));
    requests.put("missing role", "Bearer " + issuer().mint(
        claims -> claims.audience("api").claim("groups", List.of("none"))));

    Map<String, Double> before = snapshot(registry);
    StringBuilder received = new StringBuilder();
    requests.forEach((label, authorization) -> received
        .append("### ").append(label).append('\n')
        .append(RawHttp.withoutDate(RawHttp.send(
            serverPort, "GET", contextPath() + "/scoped/role", authorization)))
        .append('\n'));

    assertThat(moved(before, snapshot(registry)).entrySet().stream()
        .filter(series -> series.getKey().startsWith(REFUSED))
        .mapToDouble(Map.Entry::getValue).sum())
        .as("the count was in place while these answers were given").isEqualTo(requests.size());
    Path file = Path.of("target", "answers", recording());
    Files.createDirectories(file.getParent());
    Files.writeString(file, received);
    assertThat(received).hasToString(recorded());
  }

  private String recorded() throws IOException {
    try (InputStream in = getClass().getResourceAsStream("/answers/" + recording())) {
      return in == null ? "" : new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }

  static Issuers issuers(String prefix) {
    return Issuers.create(prefix);
  }
}
