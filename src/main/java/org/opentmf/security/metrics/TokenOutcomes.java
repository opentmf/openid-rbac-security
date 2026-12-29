package org.opentmf.security.metrics;

import com.nimbusds.jose.jwk.source.RateLimitReachedException;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.BadJWSException;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.proc.BadJWTException;
import java.text.ParseException;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.opentmf.security.jwks.JwkSetUnavailableException;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;

/**
 * Counts what becomes of the tokens one issuer's decoder is given, for both stacks.
 *
 * <p>The reason comes from the exception's type and its causes, never from a message: messages
 * change between versions and may quote the token. A token whose signature is good and whose
 * claims are not is the one case the exception does not tell apart, so its claims are asked once
 * more, one check at a time, with the validators that refused it.
 */
@RequiredArgsConstructor
public final class TokenOutcomes {

  private static final int MAX_DEPTH = 16;

  private static final MappedJwtClaimSetConverter CLAIMS =
      MappedJwtClaimSetConverter.withDefaults(Map.of());

  /** The check, with the clock skew, that Spring Security's default validators contain. */
  private static final OAuth2TokenValidator<Jwt> TIMESTAMPS = new JwtTimestampValidator();

  private final RequestTally tally;

  /** The issuer's configured name. */
  private final String issuer;

  /** The issuer's own audience check; it accepts every token when no audience is configured. */
  private final OAuth2TokenValidator<Jwt> audience;

  /** The decoder accepted a token. */
  void accepted() {
    tally.accepted(issuer);
  }

  /**
   * The decoder raised an exception. One that is neither the token's fault nor an outage becomes
   * a {@code 500}, which is no refusal, and is not counted.
   */
  void failed(String token, Throwable failure) {
    if (failure instanceof JwkSetUnavailableException) {
      tally.refused(RefusalReason.KEYS_UNAVAILABLE, issuer);
    } else if (failure instanceof BadJwtException) {
      tally.refused(reasonOf(token, failure), issuer);
    }
  }

  /**
   * Nimbus raises a plain {@link BadJOSEException} when no key fits the token's header, and uses
   * it for an algorithm it does not accept as well; both are an unknown key here. Its subtypes
   * say what else was wrong.
   */
  private RefusalReason reasonOf(String token, Throwable failure) {
    if (failure instanceof JwtValidationException) {
      return invalidClaim(token);
    }
    if (hasCause(failure, ParseException.class)) {
      return RefusalReason.UNREADABLE;
    }
    if (hasCause(failure, BadJWSException.class)) {
      return RefusalReason.BAD_SIGNATURE;
    }
    if (hasCause(failure, BadJWTException.class)) {
      return RefusalReason.OTHER;
    }
    return hasCause(failure, BadJOSEException.class)
        || hasCause(failure, RateLimitReachedException.class)
        ? RefusalReason.UNKNOWN_KEY
        : RefusalReason.OTHER;
  }

  /**
   * The first claim that is wrong. The audience comes before the dates: a fresh token cures an
   * expired one, and does nothing for a token meant for somebody else.
   */
  private RefusalReason invalidClaim(String token) {
    try {
      Map<String, Object> claims =
          CLAIMS.convert(JWTParser.parse(token).getJWTClaimsSet().getClaims());
      if (refuses(audience, JwtClaimNames.AUD, claims)) {
        return RefusalReason.WRONG_AUDIENCE;
      }
      if (refuses(TIMESTAMPS, JwtClaimNames.EXP, claims)) {
        return RefusalReason.EXPIRED;
      }
      if (refuses(TIMESTAMPS, JwtClaimNames.NBF, claims)) {
        return RefusalReason.NOT_YET_VALID;
      }
      return RefusalReason.OTHER;
    } catch (ParseException | RuntimeException unexpected) {
      // The decoder has read this token already. Whatever happens here must not replace its answer.
      return RefusalReason.OTHER;
    }
  }

  /** Asks a validator about one claim alone. */
  private static boolean refuses(
      OAuth2TokenValidator<Jwt> validator, String claim, Map<String, Object> claims) {
    Jwt alone = Jwt.withTokenValue("-").header("alg", "-").claim(claim, claims.get(claim)).build();
    return validator.validate(alone).hasErrors();
  }

  private static boolean hasCause(Throwable failure, Class<? extends Throwable> type) {
    Throwable cause = failure;
    for (int depth = 0; cause != null && depth < MAX_DEPTH; cause = cause.getCause(), depth++) {
      if (type.isInstance(cause)) {
        return true;
      }
    }
    return false;
  }
}
