package org.opentmf.security.metrics;

import java.util.Optional;
import java.util.function.Function;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authorization.ReactiveAuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.security.web.server.authorization.AuthorizationContext;
import org.springframework.security.web.server.authorization.ServerAccessDeniedHandler;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * The reactive twin of {@link ServletRefusals}. This stack dispatches nothing twice, so a refusal
 * needs no mark. It does lose the rule's decision on the way to the denied handler, which gets a
 * plain exception, so the rule leaves the reason on the exchange.
 */
@RequiredArgsConstructor
public final class ReactiveRefusals {

  private static final String REASON = ReactiveRefusals.class.getName() + ".REASON";

  private final RequestTally tally;

  /** The configured name of the issuer whose token the caller presented, if there is one. */
  private final Function<Authentication, Optional<String>> issuerOf;

  /** One issuer's decoder, counted. Its result, or its error, is passed on unchanged. */
  public ReactiveJwtDecoder counting(ReactiveJwtDecoder decoder, TokenOutcomes outcomes) {
    return token -> decoder.decode(token)
        .doOnNext(jwt -> outcomes.accepted())
        .doOnError(failure -> outcomes.failed(token, failure));
  }

  /** The entry point, counted: every {@code 401} that no decoder counted before. */
  public ServerAuthenticationEntryPoint counting(ServerAuthenticationEntryPoint entryPoint) {
    return (exchange, exception) -> Mono.defer(() -> {
      HandlerReasons.of(exception)
          .ifPresent(reason -> tally.refused(reason, RequestTally.NO_ISSUER));
      return entryPoint.commence(exchange, exception);
    });
  }

  /** The denied handler, counted: every {@code 403}. */
  public ServerAccessDeniedHandler counting(ServerAccessDeniedHandler handler) {
    return (exchange, exception) -> exchange.getPrincipal()
        .ofType(Authentication.class)
        .map(issuerOf)
        .defaultIfEmpty(Optional.empty())
        .flatMap(issuer -> {
          tally.refused(reasonOf(exchange), issuer.orElse(RequestTally.NO_ISSUER));
          return handler.handle(exchange, exception);
        });
  }

  /** The rule, unchanged, except that it leaves the reason of a denial on the exchange. */
  public static ReactiveAuthorizationManager<AuthorizationContext> notingTheReason(
      ReactiveAuthorizationManager<AuthorizationContext> rule) {
    return (authentication, context) -> rule.authorize(authentication, context)
        .doOnNext(result -> {
          if (!result.isGranted()) {
            context.getExchange().getAttributes().put(REASON, HandlerReasons.of(result));
          }
        });
  }

  private static RefusalReason reasonOf(ServerWebExchange exchange) {
    return exchange.getAttributeOrDefault(REASON, RefusalReason.DENIED);
  }
}
