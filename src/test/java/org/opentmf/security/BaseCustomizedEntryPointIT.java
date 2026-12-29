package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.opentmf.security.util.SecurityMeters.moved;
import static org.opentmf.security.util.SecurityMeters.refused;
import static org.opentmf.security.util.SecurityMeters.snapshot;

import io.micrometer.core.instrument.MeterRegistry;
import java.util.Date;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.RawHttp;
import org.opentmf.security.util.TestIssuer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Spring Security applies an application's {@code Customizer} beans to the builder before this
 * library configures it, so an entry point can be in place without being a bean. It keeps
 * answering; what only an entry point sees is then not counted.
 */
abstract class BaseCustomizedEntryPointIT {

  static final String MARK = "X-Entry-Point";

  @LocalServerPort int serverPort;
  @LocalManagementPort int managementPort;
  @Autowired MeterRegistry registry;

  abstract Issuers issuers();

  abstract String contextPath();

  @Test
  void theCustomizedEntryPoint_answersEveryRefusal_onBothPorts() {
    for (String authorization : new String[] {null, "Bearer not!a!token", expired()}) {
      assertThat(RawHttp.send(serverPort, "GET", contextPath() + "/scoped/role", authorization))
          .as("main port, %s", authorization).contains(" 401").contains(MARK + ": customizer");
      assertThat(RawHttp.send(managementPort, "GET", "/actuator/metrics", authorization))
          .as("management port, %s", authorization)
          .contains(" 401").contains(MARK + ": customizer");
    }
  }

  @Test
  void whatAnIssuersDecoderRefuses_isStillCounted() {
    Map<String, Double> before = snapshot(registry);

    String foreign = "Bearer " + issuers().stranger().mint(claims -> claims.audience("api"));
    for (String authorization : new String[] {
        expired(), null, "Bearer not!a!token", "Bearer abc", foreign}) {
      assertThat(RawHttp.send(serverPort, "GET", contextPath() + "/scoped/role", authorization))
          .as("%s", authorization).contains(" 401");
    }

    assertThat(moved(before, snapshot(registry)))
        .isEqualTo(Map.of(refused("expired", RefusedRequestCells.FIRST), 1.0));
  }

  private String expired() {
    return "Bearer " + issuers().first().mint(claims -> claims
        .audience("api")
        .issueTime(Date.from(TestIssuer.now().minusSeconds(300)))
        .expirationTime(Date.from(TestIssuer.now().minusSeconds(120))));
  }
}
