package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.opentmf.security.util.SecurityMeters.accepted;
import static org.opentmf.security.util.SecurityMeters.moved;
import static org.opentmf.security.util.SecurityMeters.refused;
import static org.opentmf.security.util.SecurityMeters.snapshot;

import io.micrometer.core.instrument.MeterRegistry;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.RawHttp;
import org.opentmf.security.util.TestIssuer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * An application whose handlers call {@code sendError}. The container then dispatches the same
 * request to {@code /error}, through the filter chain once more, where the rules refuse it a
 * second time. It is still one refused request, with the reason of the first refusal.
 */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = "spring.main.web-application-type=servlet")
class ServletRefusedRequestsSendErrorIT {

  static final Issuers ISSUERS = Issuers.create("s-send-error");

  @LocalServerPort int serverPort;
  @Autowired MeterRegistry registry;

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  @TestConfiguration(proxyBeanMethods = false)
  static class Handlers {

    @Bean
    AuthenticationEntryPoint entryPoint() {
      return (request, response, exception) -> response.sendError(401);
    }

    @Bean
    AccessDeniedHandler deniedHandler() {
      return (request, response, exception) -> response.sendError(403);
    }
  }

  @Test
  void noToken_countsOnce() {
    assertThat(countedBy(null)).isEqualTo(Map.of(refused("no_token", "other"), 1.0));
  }

  @Test
  void anExpiredToken_countsOnce_asExpired() {
    String token = ISSUERS.first().mint(claims -> claims
        .audience("api")
        .issueTime(Date.from(TestIssuer.now().minusSeconds(300)))
        .expirationTime(Date.from(TestIssuer.now().minusSeconds(120))));

    assertThat(countedBy(token)).isEqualTo(Map.of(refused("expired", "first-login"), 1.0));
  }

  @Test
  void aMissingRole_countsOnce_asAMissingRole() {
    String token = ISSUERS.first().mint(claims -> claims
        .audience("api").claim("groups", List.of("none")));

    assertThat(countedBy(token)).isEqualTo(Map.of(
        refused("missing_role", "first-login"), 1.0, accepted("first-login"), 1.0));
  }

  private Map<String, Double> countedBy(String token) {
    Map<String, Double> before = snapshot(registry);
    RawHttp.send(serverPort, "GET", "/opentmf/commons/scoped/role",
        token == null ? null : "Bearer " + token);
    return moved(before, snapshot(registry));
  }
}
