package org.opentmf.security.metrics;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Optional;
import java.util.function.Function;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;

/**
 * Counts what a servlet chain refuses, at the three places where it does: an issuer's decoder,
 * the entry point and the denied handler. Whatever is wrapped is called with the same arguments
 * as without the count, and its answer stands as it is.
 *
 * <p>A request counts once. A handler that calls {@code sendError} makes the container dispatch
 * the request to the error page, through the chain again, and the rules may refuse it there too;
 * the reason is that of the first refusal.
 */
@RequiredArgsConstructor
public final class ServletRefusals {

  private static final String COUNTED = ServletRefusals.class.getName() + ".COUNTED";

  private final RequestTally tally;

  /** The configured name of the issuer whose token the caller presented, if there is one. */
  private final Function<Authentication, Optional<String>> issuerOf;

  /** One issuer's decoder, counted. Its result, or its exception, is passed on unchanged. */
  public JwtDecoder counting(JwtDecoder decoder, TokenOutcomes outcomes) {
    return token -> {
      try {
        Jwt jwt = decoder.decode(token);
        outcomes.accepted();
        return jwt;
      } catch (RuntimeException failure) {
        outcomes.failed(token, failure);
        throw failure;
      }
    };
  }

  /** The entry point, counted: every {@code 401} that no decoder counted before. */
  public AuthenticationEntryPoint counting(AuthenticationEntryPoint entryPoint) {
    return (request, response, exception) -> {
      if (markCounted(request)) {
        reasonOf(request, exception)
            .ifPresent(reason -> tally.refused(reason, RequestTally.NO_ISSUER));
      }
      entryPoint.commence(request, response, exception);
    };
  }

  /** The denied handler, counted: every {@code 403}. */
  public AccessDeniedHandler counting(AccessDeniedHandler handler) {
    return (request, response, exception) -> {
      if (markCounted(request)) {
        tally.refused(reasonOf(exception), issuerOf
            .apply(SecurityContextHolder.getContext().getAuthentication())
            .orElse(RequestTally.NO_ISSUER));
      }
      handler.handle(request, response, exception);
    };
  }

  /**
   * Marks a request whose refusal is counted.
   *
   * @return whether it was not marked before
   */
  public static boolean markCounted(HttpServletRequest request) {
    boolean first = request.getAttribute(COUNTED) == null;
    request.setAttribute(COUNTED, Boolean.TRUE);
    return first;
  }

  private static RefusalReason reasonOf(AccessDeniedException exception) {
    return HandlerReasons.of(exception instanceof AuthorizationDeniedException denied
        ? denied.getAuthorizationResult()
        : null);
  }

  /**
   * The bearer filter refuses a token that is bound to a DPoP key only after the decoder accepted
   * it, with the very exception a malformed header gets. The header tells the two apart.
   */
  private static Optional<RefusalReason> reasonOf(
      HttpServletRequest request, AuthenticationException exception) {
    return HandlerReasons.of(exception).map(reason ->
        reason == RefusalReason.UNREADABLE
            && !(exception instanceof InvalidBearerTokenException)
            && hasReadableHeader(request)
            ? RefusalReason.OTHER
            : reason);
  }

  private static boolean hasReadableHeader(HttpServletRequest request) {
    try {
      return new DefaultBearerTokenResolver().resolve(request) != null;
    } catch (OAuth2AuthenticationException malformed) {
      return false;
    }
  }
}
