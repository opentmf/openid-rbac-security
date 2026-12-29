package org.opentmf.security.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.security.web.server.authorization.ServerAccessDeniedHandler;
import reactor.core.publisher.Mono;

/**
 * What no request to the test application causes: exceptions an application raises itself, and
 * failures of a decoder that are not the token's fault.
 */
class RefusalReasonsTest {

  private static final AccessDeniedException PLAIN_DENIAL =
      new AccessDeniedException("of the application");
  private static final AuthorizationDeniedException EXPRESSION_DENIAL =
      new AuthorizationDeniedException("by an expression", new AuthorizationDecision(false));
  private static final BadCredentialsException OWN_AUTHENTICATION =
      new BadCredentialsException("of the application");

  private final RequestTally tally = new RequestTally(List.of("idp"));
  private final ServletRefusals servlet =
      new ServletRefusals(tally, RefusalReasonsTest::noIssuer);
  private final ReactiveRefusals reactive =
      new ReactiveRefusals(tally, RefusalReasonsTest::noIssuer);
  private final TokenOutcomes outcomes =
      new TokenOutcomes(tally, "idp", jwt -> OAuth2TokenValidatorResult.success());

  private final AtomicReference<Exception> handled = new AtomicReference<>();

  @Test
  void servlet_theApplicationsOwnDenials_areDenied_andReachItsHandlerUnchanged() throws Exception {
    AccessDeniedHandler own = (request, response, exception) -> handled.set(exception);
    AccessDeniedHandler counted = servlet.counting(own);

    counted.handle(new MockHttpServletRequest(), new MockHttpServletResponse(), PLAIN_DENIAL);
    assertThat(handled).hasValue(PLAIN_DENIAL);
    counted.handle(new MockHttpServletRequest(), new MockHttpServletResponse(), EXPRESSION_DENIAL);
    assertThat(handled).hasValue(EXPRESSION_DENIAL);

    assertThat(counts()).isEqualTo(Map.of("denied/other", 2L));
  }

  @Test
  void reactive_theApplicationsOwnDenials_areDenied_andReachItsHandlerUnchanged() {
    ServerAccessDeniedHandler own =
        (exchange, exception) -> Mono.fromRunnable(() -> handled.set(exception));
    ServerAccessDeniedHandler counted = reactive.counting(own);

    counted.handle(exchange(), PLAIN_DENIAL).block();
    assertThat(handled).hasValue(PLAIN_DENIAL);
    counted.handle(exchange(), EXPRESSION_DENIAL).block();
    assertThat(handled).hasValue(EXPRESSION_DENIAL);

    assertThat(counts()).isEqualTo(Map.of("denied/other", 2L));
  }

  @Test
  void servlet_anAuthenticationFailureOfTheApplicationsOwn_isOther() throws Exception {
    AuthenticationEntryPoint own = (request, response, exception) -> handled.set(exception);

    servlet.counting(own).commence(
        new MockHttpServletRequest(), new MockHttpServletResponse(), OWN_AUTHENTICATION);

    assertThat(handled).hasValue(OWN_AUTHENTICATION);
    assertThat(counts()).isEqualTo(Map.of("other/other", 1L));
  }

  @Test
  void reactive_anAuthenticationFailureOfTheApplicationsOwn_isOther() {
    ServerAuthenticationEntryPoint own =
        (exchange, exception) -> Mono.fromRunnable(() -> handled.set(exception));

    reactive.counting(own).commence(exchange(), OWN_AUTHENTICATION).block();

    assertThat(handled).hasValue(OWN_AUTHENTICATION);
    assertThat(counts()).isEqualTo(Map.of("other/other", 1L));
  }

  /** Spring Security answers this one {@code 500}: it is a fault of the service. */
  @Test
  void aDecoderFailureThatIsNotTheTokensFault_isNoRefusal() {
    JwtException fault = new JwtException("the decoder is broken");
    JwtDecoder servletDecoder = token -> {
      throw fault;
    };
    ReactiveJwtDecoder reactiveDecoder = token -> Mono.error(fault);

    assertThatThrownBy(() -> servlet.counting(servletDecoder, outcomes).decode("t"))
        .isSameAs(fault);
    assertThatThrownBy(() -> reactive.counting(reactiveDecoder, outcomes).decode("t").block())
        .isSameAs(fault);

    assertThat(counts()).isEmpty();
  }

  /** Naming the reason reads the token again, and may not turn a {@code 401} into a fault. */
  @Test
  void aTokenThatCannotBeReadAgain_keepsItsException_andIsOther() {
    JwtValidationException refusal =
        new JwtValidationException("invalid", List.of(new OAuth2Error("invalid_token")));
    JwtDecoder decoder = token -> {
      throw refusal;
    };

    assertThatThrownBy(() -> servlet.counting(decoder, outcomes).decode("not a token"))
        .isSameAs(refusal);

    assertThat(counts()).isEqualTo(Map.of("other/idp", 1L));
  }

  private Map<String, Long> counts() {
    return tally.refusals().entrySet().stream()
        .filter(series -> series.getValue().sum() > 0)
        .collect(Collectors.toMap(
            series -> series.getKey().reason().label() + "/" + series.getKey().issuer(),
            series -> series.getValue().sum()));
  }

  private static MockServerWebExchange exchange() {
    return MockServerWebExchange.from(MockServerHttpRequest.get("/"));
  }

  private static Optional<String> noIssuer(Authentication caller) {
    return Optional.empty();
  }
}
