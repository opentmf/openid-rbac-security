package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;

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
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * Scope support on the reactive stack's management port: the reactive twin of
 * {@link ManagementServletScopeIT}, held to the same table cell by cell.
 */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true",
        "management.server.port=0",
        "management.endpoints.web.exposure.include="
            + "health,info,metrics,env,beans,conditions,loggers"
    })
@TestInstance(Lifecycle.PER_CLASS)
class ManagementReactiveScopeIT {

  static final Map<Issuer, TestIssuer> ISSUERS = ScopeCells.issuers("reactive-management-scope");

  @LocalManagementPort int managementPort;
  WebTestClient webTestClient;

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    ScopeCells.trust(registry, ISSUERS);
    ScopeCells.managementPortRules(registry);
  }

  @BeforeAll
  void beforeAll() {
    webTestClient =
        WebTestClient.bindToServer().baseUrl("http://localhost:" + managementPort).build();
  }

  static Stream<Cell> cells() {
    return ScopeCells.managementPort();
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("cells")
  void scopes(Cell cell) {
    EntityExchangeResult<byte[]> result = exchange(cell.method(), cell.path(), cell.caller());

    assertThat(result.getStatus().value()).as("status").isEqualTo(cell.status());
    if (cell.status() == 403) {
      assertThat(result.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE))
          .as("a denial names no scope and no role")
          .isEqualTo(ScopeCells.GENERIC_DENIAL);
      assertThat(result.getResponseBody()).as("a denial has no body").isNull();
    }
    if (cell.status() == 401) {
      assertThat(result.getResponseHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE)).isNotNull();
    }
  }

  private EntityExchangeResult<byte[]> exchange(String method, String path, Caller caller) {
    WebTestClient.RequestBodySpec request =
        webTestClient.method(HttpMethod.valueOf(method)).uri(path);
    String token = caller.token(ISSUERS);
    if (token != null) {
      request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
    }
    return request.exchange().expectBody().returnResult();
  }
}
