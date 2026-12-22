package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * Where the scopes of a token come from: the claim its own issuer names, and nowhere else.
 */
class TokenScopesTest {

  private static final Resource JWK_SET = new ClassPathResource("jwk-set.json");
  private static final Instant FIXED_NOW = Instant.parse("2026-01-01T12:00:00Z");

  private static final String KEYCLOAK = "https://keycloak.test/realms/one";
  private static final String ENTRA = "https://login.example.test/tenant/v2.0";
  private static final String SILENT = "https://silent.test/realms/two";

  @Test
  void singleIssuerMode_readsTheOneConfiguredClaim_whateverTheTokensIssuer() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(null, "scope")));

    assertThat(scopes.of(authenticated("https://anyone.test", Map.of("scope", "a b"))))
        .containsExactly("a", "b");
    assertThat(scopes.of(authenticated(null, Map.of("scope", "a")))).containsExactly("a");
  }

  @Test
  void singleIssuerMode_withoutAClaim_readsNoScope() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(null, null)));

    assertThat(scopes.of(authenticated(KEYCLOAK, Map.of("scope", "a b")))).isEmpty();
    assertThat(scopes.readsAnyScope()).isFalse();
  }

  @Test
  void multiIssuerMode_readsTheClaimOfTheTokensOwnIssuer() {
    TokenScopes scopes = TokenScopes.from(List.of(
        issuer(KEYCLOAK, "scope"), issuer(ENTRA, "scp"), issuer(SILENT, null)));
    Map<String, Object> bothClaims = Map.of("scope", "from.scope", "scp", "from.scp");

    assertThat(scopes.of(authenticated(KEYCLOAK, bothClaims))).containsExactly("from.scope");
    assertThat(scopes.of(authenticated(ENTRA, bothClaims))).containsExactly("from.scp");
    assertThat(scopes.readsAnyScope()).isTrue();
  }

  @Test
  void multiIssuerMode_anIssuerWithoutAClaim_hasNoScopes_evenWhenTheTokenCarriesSome() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(KEYCLOAK, "scope"), issuer(SILENT, null)));

    assertThat(scopes.of(authenticated(SILENT, Map.of("scope", "a b")))).isEmpty();
  }

  @Test
  void multiIssuerMode_anUnknownOrMissingIssuer_hasNoScopes() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(KEYCLOAK, "scope"), issuer(ENTRA, "scp")));

    assertThat(scopes.of(authenticated("https://attacker.test", Map.of("scope", "a")))).isEmpty();
    assertThat(scopes.of(authenticated(null, Map.of("scope", "a")))).isEmpty();
  }

  @Test
  void anAuthenticationThatCarriesNoJwt_hasNoScopes() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(null, "scope")));
    Authentication password = UsernamePasswordAuthenticationToken.authenticated(
        "user", "secret", AuthorityUtils.createAuthorityList("scope", "a"));
    Authentication anonymous = new AnonymousAuthenticationToken(
        "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

    assertThat(scopes.of(password)).isEmpty();
    assertThat(scopes.of(anonymous)).isEmpty();
    assertThat(scopes.of(null)).isEmpty();
  }

  /** The guarantee behind "scopes are not authorities": they are read from the token only. */
  @Test
  void authoritiesAreNeverReadAsScopes() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(null, "scope")));
    Jwt jwt = jwt(null, Map.of("scope", "a"));
    Authentication authentication = new JwtAuthenticationToken(
        jwt, AuthorityUtils.createAuthorityList("orders.write", "SCOPE_orders.write"), "user");

    assertThat(scopes.of(authentication)).containsExactly("a");
  }

  @Test
  void aTokenWithoutTheClaim_hasNoScopes() {
    TokenScopes scopes = TokenScopes.from(List.of(issuer(ENTRA, "scp")));

    assertThat(scopes.of(authenticated(ENTRA, Map.of("roles", List.of("Orders.Write")))))
        .isEmpty();
  }

  // ------------------------------------------------------------------ naming the issuer

  @Test
  void issuerName_isTheConfiguredNameOfTheTokensIssuer() {
    TokenScopes multi = TokenScopes.from(List.of(issuer(KEYCLOAK, "scope"), issuer(SILENT, null)));
    TokenScopes single = TokenScopes.from(List.of(issuer(null, "scope")));

    assertThat(multi.issuerName(authenticated(KEYCLOAK, Map.of()))).isEqualTo(KEYCLOAK);
    assertThat(multi.issuerName(authenticated(SILENT, Map.of()))).isEqualTo(SILENT);
    assertThat(single.issuerName(authenticated("https://anyone.test", Map.of())))
        .isEqualTo("single-issuer");
  }

  /** The name is a configured one or a fixed word; a token's own claim is never echoed. */
  @Test
  void issuerName_neverEchoesAnUntrustedIssuer_orAnAuthenticationWithoutAJwt() {
    TokenScopes multi = TokenScopes.from(List.of(issuer(KEYCLOAK, "scope")));
    Authentication password =
        UsernamePasswordAuthenticationToken.authenticated("user", "secret", List.of());

    assertThat(multi.issuerName(authenticated("https://attacker.test", Map.of())))
        .isEqualTo("unknown");
    assertThat(multi.issuerName(authenticated(null, Map.of()))).isEqualTo("unknown");
    assertThat(multi.issuerName(password)).isEqualTo("unknown");
  }

  // ------------------------------------------------------------------ the trust line

  @Test
  void describe_saysWhereAnIssuersScopesComeFrom_onlyOnceScopesAreInUse() {
    ResolvedIssuer reading = issuer(KEYCLOAK, "scope");
    ResolvedIssuer silent = issuer(SILENT, null);

    assertThat(TokenScopes.from(List.of(reading, silent)).describe(reading))
        .isEqualTo(", scopes from claim 'scope'");
    assertThat(TokenScopes.from(List.of(reading, silent)).describe(silent))
        .isEqualTo(", scopes not read (rules that name scopes refuse this issuer's tokens)");
    assertThat(TokenScopes.from(List.of(silent)).describe(silent))
        .as("a configuration that reads no scope keeps the line of earlier releases").isEmpty();
  }

  private static Authentication authenticated(String issuer, Map<String, Object> claims) {
    return new JwtAuthenticationToken(jwt(issuer, claims), List.of(), "user");
  }

  private static Jwt jwt(String issuer, Map<String, Object> claims) {
    Jwt.Builder builder = Jwt.withTokenValue("test-token")
        .header("alg", "RS256")
        .claim("sub", "test-subject")
        .claims(all -> all.putAll(claims))
        .issuedAt(FIXED_NOW)
        .expiresAt(FIXED_NOW.plusSeconds(3600));
    if (issuer != null) {
      builder.claim("iss", issuer);
    }
    return builder.build();
  }

  private static ResolvedIssuer issuer(String issuer, String scopeClaim) {
    return new ResolvedIssuer(
        issuer == null ? "single-issuer" : issuer, issuer, JWK_SET, "sub", List.of(), "roles",
        List.of(), null, scopeClaim);
  }
}
