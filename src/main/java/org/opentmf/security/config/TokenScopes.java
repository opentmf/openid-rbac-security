package org.opentmf.security.config;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.opentmf.security.jwt.JwtUtil;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;

/**
 * Reads the scopes of the token behind an authentication, from the claim that token's own issuer
 * is configured with. Stack-neutral: servlet and reactive rule checks ask the same object.
 *
 * <p>Scopes are deliberately not part of the authentication's authorities, so this is the one
 * place they come from. An authentication that carries no {@link Jwt}, a token of an issuer
 * without a scope claim, and in multi-issuer mode a token whose {@code iss} matches no trusted
 * issuer all have no scopes, and a rule that names scopes refuses them.
 */
public final class TokenScopes {

  /** What an issuer is called in a log line when the token names none this service trusts. */
  private static final String UNKNOWN_ISSUER = "unknown";

  /** The one claim of single-issuer mode, where the token's {@code iss} is not looked at. */
  private final String singleIssuerClaim;

  /** The label of the one issuer of single-issuer mode. */
  private final String singleIssuerName;

  /** Multi-issuer mode: the claim of each issuer that has one, by {@code iss} value. */
  private final Map<String, String> claimByIssuer;

  /** Multi-issuer mode: the configured name of each issuer, by {@code iss} value. */
  private final Map<String, String> nameByIssuer;

  private final boolean routedByIssuer;

  private TokenScopes(String singleIssuerClaim, String singleIssuerName,
      Map<String, String> claimByIssuer, Map<String, String> nameByIssuer,
      boolean routedByIssuer) {
    this.singleIssuerClaim = singleIssuerClaim;
    this.singleIssuerName = singleIssuerName;
    this.claimByIssuer = claimByIssuer;
    this.nameByIssuer = nameByIssuer;
    this.routedByIssuer = routedByIssuer;
  }

  /**
   * Builds the reader for the trusted issuers, as {@link CommonConfig#resolveIssuers} lists them.
   *
   * @param issuers the trusted issuers, never empty
   * @return the reader
   */
  public static TokenScopes from(List<ResolvedIssuer> issuers) {
    if (issuers.size() == 1 && !issuers.get(0).pinsIssuer()) {
      ResolvedIssuer single = issuers.get(0);
      return new TokenScopes(single.scopeClaim(), single.name(), Map.of(), Map.of(), false);
    }
    Map<String, String> claims = new HashMap<>();
    Map<String, String> names = new HashMap<>();
    for (ResolvedIssuer issuer : issuers) {
      names.put(issuer.issuer(), issuer.name());
      if (issuer.readsScopes()) {
        claims.put(issuer.issuer(), issuer.scopeClaim());
      }
    }
    return new TokenScopes(null, null, Map.copyOf(claims), Map.copyOf(names), true);
  }

  /**
   * Whether any trusted issuer has a scope claim. When none has, no token can ever satisfy a rule
   * that names scopes.
   */
  public boolean readsAnyScope() {
    return routedByIssuer ? !claimByIssuer.isEmpty() : singleIssuerClaim != null;
  }

  /**
   * The scopes of the token behind the authentication.
   *
   * @param authentication the caller, or {@code null}
   * @return the scopes, never {@code null}; empty when there is no token to read them from
   */
  public Set<String> of(Authentication authentication) {
    if (authentication == null || !(authentication.getPrincipal() instanceof Jwt jwt)) {
      return Set.of();
    }
    String claim = routedByIssuer
        ? claimOf(jwt.getClaimAsString(JwtClaimNames.ISS))
        : singleIssuerClaim;
    return JwtUtil.extractScopes(jwt, claim);
  }

  private String claimOf(String issuer) {
    return issuer == null ? null : claimByIssuer.get(issuer);
  }

  /**
   * The configured name of the issuer whose token the authentication carries, for a log line.
   * Always a value from the configuration or a fixed word: a token's own {@code iss} is never
   * echoed.
   *
   * @param authentication the caller, or {@code null}
   * @return the issuer's configured name, or {@code unknown}
   */
  public String issuerName(Authentication authentication) {
    return configuredIssuer(authentication).orElse(UNKNOWN_ISSUER);
  }

  /**
   * The configured name of the issuer whose token the authentication carries.
   *
   * @param authentication the caller, or {@code null}
   * @return the issuer's configured name, or empty when no configured issuer applies
   */
  public Optional<String> configuredIssuer(Authentication authentication) {
    if (authentication == null || !(authentication.getPrincipal() instanceof Jwt jwt)) {
      return Optional.empty();
    }
    return routedByIssuer
        ? Optional.ofNullable(jwt.getClaimAsString(JwtClaimNames.ISS)).map(nameByIssuer::get)
        : Optional.of(singleIssuerName);
  }

  /**
   * The scope part of an issuer's startup line. Empty while no trusted issuer reads scopes, so a
   * configuration that does not use scopes logs the line of earlier releases unchanged.
   *
   * @param issuer one of the trusted issuers
   * @return the fragment to insert after the roles claim, possibly empty
   */
  public String describe(ResolvedIssuer issuer) {
    if (!readsAnyScope()) {
      return "";
    }
    return issuer.readsScopes()
        ? ", scopes from claim '" + issuer.scopeClaim() + "'"
        : ", scopes not read (rules that name scopes refuse this issuer's tokens)";
  }
}
