package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestInstance.Lifecycle;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentmf.security.ScopeCells.Caller;
import org.opentmf.security.ScopeCells.Cell;
import org.opentmf.security.ScopeCells.Issuer;
import org.opentmf.security.util.TestIssuer;
import org.opentmf.security.util.TestRestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Scope support on the servlet stack's management port: every cell of
 * {@link ScopeCells#managementPort()}, where both match settings default to {@code all} for the
 * section and single rules turn them back to {@code any}.
 */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "management.server.port=0",
        "management.endpoints.web.exposure.include="
            + "health,info,metrics,env,beans,conditions,loggers"
    })
@TestInstance(Lifecycle.PER_CLASS)
class ManagementServletScopeIT {

  static final Map<Issuer, TestIssuer> ISSUERS = ScopeCells.issuers("servlet-management-scope");

  @LocalManagementPort int managementPort;
  TestRestClient restClient;

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    ScopeCells.trust(registry, ISSUERS);
    ScopeCells.managementPortRules(registry);
  }

  @BeforeAll
  void beforeAll() {
    restClient = new TestRestClient();
  }

  static Stream<Cell> cells() {
    return ScopeCells.managementPort();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cells")
  void scopes(Cell cell) {
    ResponseEntity<String> response = exchange(cell.method(), cell.path(), cell.caller());

    assertThat(response.getStatusCode().value()).as("status").isEqualTo(cell.status());
    if (cell.status() == 403) {
      assertThat(response.getHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
          .as("a denial names no scope and no role")
          .isEqualTo(ScopeCells.GENERIC_DENIAL);
      assertThat(response.getBody()).as("a denial has no body").isNull();
    }
    if (cell.status() == 401) {
      assertThat(response.getHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE)).isNotNull();
    }
  }

  private ResponseEntity<String> exchange(String method, String path, Caller caller) {
    HttpHeaders headers = new HttpHeaders();
    String token = caller.token(ISSUERS);
    if (token != null) {
      headers.setBearerAuth(token);
    }
    return restClient.exchange(
        URI.create("http://localhost:" + managementPort + path),
        HttpMethod.valueOf(method),
        new HttpEntity<>(headers));
  }
}
