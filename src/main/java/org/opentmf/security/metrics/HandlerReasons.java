package org.opentmf.security.metrics;

import java.util.Optional;
import lombok.experimental.UtilityClass;
import org.opentmf.security.config.AccessRuleDecision;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authorization.AuthorityAuthorizationDecision;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

/**
 * The reasons that show at the entry point and at the denied handler, for both stacks: again from
 * types alone, because the reactive message for an unknown issuer quotes the token's own
 * {@code iss}.
 */
@UtilityClass
class HandlerReasons {

  /**
   * Why the entry point is asked to answer.
   *
   * @return the reason, or empty when an issuer's decoder refused the token and counted it already
   */
  static Optional<RefusalReason> of(AuthenticationException exception) {
    if (exception.getCause() instanceof JwtException) {
      return Optional.empty();
    }
    // The servlet stack raises the first of these for a request without a token, the reactive
    // stack the second.
    if (exception instanceof InsufficientAuthenticationException
        || exception instanceof AuthenticationCredentialsNotFoundException) {
      return Optional.of(RefusalReason.NO_TOKEN);
    }
    if (exception instanceof InvalidBearerTokenException) {
      return Optional.of(namesNoTrustedIssuer(exception)
          ? RefusalReason.UNKNOWN_ISSUER
          : RefusalReason.UNREADABLE);
    }
    return Optional.of(exception instanceof OAuth2AuthenticationException
        ? RefusalReason.UNREADABLE
        : RefusalReason.OTHER);
  }

  /**
   * The issuer resolvers give a token they cannot parse the parser's exception as its cause. A
   * token they can parse has none, or, on the reactive stack, a second exception of the same type.
   */
  private static boolean namesNoTrustedIssuer(AuthenticationException exception) {
    return exception.getCause() == null
        || exception.getCause() instanceof InvalidBearerTokenException;
  }

  /** Why the access rules denied an authenticated caller. */
  static RefusalReason of(AuthorizationResult result) {
    if (result instanceof AccessRuleDecision decision) {
      return decision.missing();
    }
    return result instanceof AuthorityAuthorizationDecision
        ? RefusalReason.MISSING_ROLE
        : RefusalReason.DENIED;
  }
}
