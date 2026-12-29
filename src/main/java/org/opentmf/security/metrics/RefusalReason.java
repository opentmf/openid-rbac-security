package org.opentmf.security.metrics;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

/**
 * Why a request was refused: the values of the {@code reason} label of
 * {@code opentmf.security.requests.refused}. A fixed list, so that nothing a caller sends can add
 * a series.
 *
 * <p>The first group is answered {@code 401}, the second {@code 403}, the last {@code 503}.
 */
public enum RefusalReason {

  /** The request carries no bearer token. */
  NO_TOKEN,
  /** The {@code Authorization} header or the token in it cannot be parsed. */
  UNREADABLE,
  /** The token names no issuer, or one that is not configured. */
  UNKNOWN_ISSUER,
  /** No published key of the issuer fits the token's header. */
  UNKNOWN_KEY,
  /** The issuer's key is known and the signature does not match it. */
  BAD_SIGNATURE,
  /** The token has run out. */
  EXPIRED,
  /** The token is not valid yet. */
  NOT_YET_VALID,
  /** The token is not meant for one of the issuer's configured audiences. */
  WRONG_AUDIENCE,
  /** The token was refused for a reason that has no name of its own. */
  OTHER,

  /** The caller does not hold the roles the access rule names. */
  MISSING_ROLE,
  /** The caller holds the roles, but not the scopes the access rule names. */
  MISSING_SCOPE,
  /** Any other denial: a blacklisted path, a path without a rule, the application's own check. */
  DENIED,

  /** The issuer's signing keys could not be obtained, so the token could not be checked. */
  KEYS_UNAVAILABLE;

  /** What a refusal can be about once a configured issuer applies to the request. */
  static final Set<RefusalReason> OF_AN_ISSUER = Collections.unmodifiableSet(
      EnumSet.complementOf(EnumSet.of(NO_TOKEN, UNKNOWN_ISSUER)));

  /** What a refusal can be about when none does. */
  static final Set<RefusalReason> WITHOUT_AN_ISSUER = Collections.unmodifiableSet(EnumSet.of(
      NO_TOKEN, UNREADABLE, UNKNOWN_ISSUER, OTHER, MISSING_ROLE, MISSING_SCOPE, DENIED));

  /** The value of the {@code reason} label. */
  public String label() {
    return name().toLowerCase(Locale.ROOT);
  }
}
