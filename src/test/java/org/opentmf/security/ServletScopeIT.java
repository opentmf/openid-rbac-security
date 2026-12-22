package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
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
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.client.ResponseErrorHandler;
import org.springframework.web.client.RestTemplate;

/**
 * Scope support on the servlet stack's main port, through a real Tomcat: every cell of
 * {@link ScopeCells#mainPort()}, and on every denial the proof that the response says nothing
 * about which scope or role was missing.
 */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = "spring.main.web-application-type=servlet")
@TestInstance(Lifecycle.PER_CLASS)
class ServletScopeIT {

  static final Map<Issuer, TestIssuer> ISSUERS = ScopeCells.issuers("servlet-scope");

  private static final ResponseErrorHandler NEVER_ERROR = response -> false;

  @LocalServerPort int serverPort;
  RestTemplate restTemplate;

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    ScopeCells.trust(registry, ISSUERS);
    ScopeCells.mainPortRules(registry);
  }

  @BeforeAll
  void beforeAll() {
    restTemplate = new RestTemplate(new JdkClientHttpRequestFactory());
    restTemplate.setErrorHandler(NEVER_ERROR);
  }

  static Stream<Cell> cells() {
    return ScopeCells.mainPort();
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

  /**
   * Scopes decide rules and nothing else: with a scope claim configured and a token full of
   * scopes, the authorities the application sees are still exactly the roles.
   */
  @Test
  void theCallersAuthorities_areItsRoles_andNeverItsScopes() {
    ResponseEntity<String> response =
        exchange("GET", "/scoped/authorities", ScopeCells.ONE_ROLE_AND_SCOPES);

    assertThat(response.getStatusCode().value()).isEqualTo(200);
    assertThat(response.getBody()).isEqualTo("read");
  }

  private ResponseEntity<String> exchange(String method, String path, Caller caller) {
    HttpHeaders headers = new HttpHeaders();
    String token = caller.token(ISSUERS);
    if (token != null) {
      headers.setBearerAuth(token);
    }
    return restTemplate.exchange(
        URI.create("http://localhost:" + serverPort + "/opentmf/commons" + path),
        HttpMethod.valueOf(method),
        new HttpEntity<>(headers),
        String.class);
  }
}
