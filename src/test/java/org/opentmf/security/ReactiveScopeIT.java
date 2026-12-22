package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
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
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * Scope support on the reactive stack's main port, through a real Netty server: the reactive
 * twin of {@link ServletScopeIT}, held to the same table cell by cell.
 */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true"
    })
@TestInstance(Lifecycle.PER_CLASS)
class ReactiveScopeIT {

  static final Map<Issuer, TestIssuer> ISSUERS = ScopeCells.issuers("reactive-scope");

  @LocalServerPort int serverPort;
  WebTestClient webTestClient;

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    ScopeCells.trust(registry, ISSUERS);
    ScopeCells.mainPortRules(registry);
  }

  @BeforeAll
  void beforeAll() {
    webTestClient = WebTestClient.bindToServer().baseUrl("http://localhost:" + serverPort).build();
  }

  static Stream<Cell> cells() {
    return ScopeCells.mainPort();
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

  /**
   * Scopes decide rules and nothing else: with a scope claim configured and a token full of
   * scopes, the authorities the application sees are still exactly the roles.
   */
  @Test
  void theCallersAuthorities_areItsRoles_andNeverItsScopes() {
    EntityExchangeResult<byte[]> result =
        exchange("GET", "/scoped/authorities", ScopeCells.ONE_ROLE_AND_SCOPES);

    assertThat(result.getStatus().value()).isEqualTo(200);
    assertThat(new String(result.getResponseBody(), StandardCharsets.UTF_8)).isEqualTo("read");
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
