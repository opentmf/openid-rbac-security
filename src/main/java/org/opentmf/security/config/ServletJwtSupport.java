package org.opentmf.security.config;

import static org.opentmf.security.config.CommonConfig.resolveIssuers;

import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.opentmf.security.jwks.TrustedIssuerKeys;
import org.opentmf.security.jwt.CompositeJwtDecoder;
import org.opentmf.security.jwt.GrantedAuthoritiesConverter;
import org.opentmf.security.jwt.ServletJwtPrincipalConverter;
import org.opentmf.security.metrics.RequestTally;
import org.opentmf.security.metrics.ServletRefusals;
import org.opentmf.security.metrics.TokenOutcomes;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerAuthenticationManagerResolver;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Everything the servlet filter chains need to validate tokens, in one place so the main-port
 * and management-port chains cannot drift apart.
 *
 * <p>Single-issuer mode (no {@code opentmf.security.issuers}) wires one decoder and one
 * converter exactly as every release before 2.3.0 did. Multi-issuer mode instead wires an
 * {@link AuthenticationManagerResolver} that selects the decoder AND the claim mapping by the
 * token's {@code iss}; a token whose issuer is unknown or absent is rejected with
 * {@code 401 invalid_token} rather than falling back to another issuer.
 *
 * <p>The two are mutually exclusive by Spring Security's own rule: configuring an
 * authentication-manager resolver forbids also configuring {@code jwt()} on the same
 * resource-server configurer, which is why {@link #apply(OAuth2ResourceServerConfigurer)}
 * owns the branch instead of each chain repeating it.
 *
 * @author Gokhan Demir
 */
@Slf4j
public class ServletJwtSupport {

  private final AuthenticationManagerResolver<HttpServletRequest> authenticationManagerResolver;
  private final Converter<Jwt, AbstractAuthenticationToken> authenticationConverter;

  /**
   * The decoder bean exposed to {@code JwtService} and to consumers injecting
   * {@link JwtDecoder}. In multi-issuer mode this routes by {@code iss} so those callers work
   * across every configured issuer.
   */
  @Getter
  private final JwtDecoder decoder;

  /** The decoder of single-issuer mode as the chains use it, or {@code null}. */
  private final JwtDecoder countedDecoder;

  /**
   * Counts what the chains refuse. Both ports wrap their entry point and their denied handler
   * with it.
   */
  @Getter
  private final ServletRefusals refusals;

  /**
   * Reads the scopes of a validated token from its own issuer's scope claim, for the rules that
   * name scopes. Built from the same resolved issuers as the decoders, so the main-port and the
   * management-port chain read them identically.
   */
  @Getter
  private final TokenScopes tokenScopes;

  /** Builds a support whose requests are counted into a tally of its own, which no meter reads. */
  public ServletJwtSupport(OpenTmfSecurityProperties properties, TrustedIssuerKeys keys) {
    this(properties, keys, new RequestTally(keys.names()));
  }

  /**
   * Builds the validation both chains share.
   *
   * @param tally counts the requests of both chains; the exposed {@link #getDecoder() decoder} is
   *     for the application's own use and is not counted
   */
  public ServletJwtSupport(
      OpenTmfSecurityProperties properties, TrustedIssuerKeys keys, RequestTally tally) {
    List<ResolvedIssuer> issuers = resolveIssuers(properties);
    this.tokenScopes = TokenScopes.from(issuers);
    this.refusals = new ServletRefusals(tally, tokenScopes::configuredIssuer);
    if (issuers.size() == 1 && !issuers.get(0).pinsIssuer()) {
      ResolvedIssuer single = issuers.get(0);
      this.decoder = JwtDecoderFactory.servletDecoder(single, keys.forIssuer(0, single));
      this.countedDecoder = refusals.counting(decoder, outcomes(single, tally));
      this.authenticationConverter = converterFor(single);
      this.authenticationManagerResolver = null;
      return;
    }
    Map<String, JwtDecoder> decoders = new LinkedHashMap<>();
    Map<String, AuthenticationManager> managers = new LinkedHashMap<>();
    for (int i = 0; i < issuers.size(); i++) {
      ResolvedIssuer issuer = issuers.get(i);
      JwtDecoder issuerDecoder =
          JwtDecoderFactory.servletDecoder(issuer, keys.forIssuer(i, issuer));
      decoders.put(issuer.issuer(), issuerDecoder);
      managers.put(issuer.issuer(), authenticationManager(
          issuer, refusals.counting(issuerDecoder, outcomes(issuer, tally))));
      log.info("Trusting JWT issuer '{}' ({}), roles from claim '{}'{}, principal from claim"
              + " '{}', audience validation {}.",
          issuer.name(), issuer.issuer(), issuer.authoritiesClaim(),
          tokenScopes.describe(issuer), issuer.userClaim(),
          issuer.audiences().isEmpty() ? "disabled" : "restricted to " + issuer.audiences());
    }
    this.decoder = new CompositeJwtDecoder(decoders);
    this.countedDecoder = null;
    this.authenticationConverter = null;
    this.authenticationManagerResolver =
        new JwtIssuerAuthenticationManagerResolver(managers::get);
  }

  /**
   * Applies token validation to a resource-server configurer — the single place that decides
   * between the single-issuer and multi-issuer wiring.
   */
  public void apply(OAuth2ResourceServerConfigurer<HttpSecurity> oauth2) {
    if (authenticationManagerResolver != null) {
      oauth2.authenticationManagerResolver(authenticationManagerResolver);
    } else {
      oauth2.jwt(jwt -> jwt.decoder(countedDecoder)
          .jwtAuthenticationConverter(authenticationConverter));
    }
  }

  /**
   * Has the chain count what its entry point answers, without ever taking the place of an entry
   * point the application chose. Spring Security applies an application's {@code Customizer}
   * beans before a chain is configured here; a resource server they touched may have an entry
   * point of theirs, which nothing lets us read, so it is left alone and what only it sees is not
   * counted.
   *
   * @param entryPoint the application's entry point bean, or {@code null}
   * @param customized what {@link #isCustomized} said before the chain was configured
   */
  public void countEntryPoint(OAuth2ResourceServerConfigurer<HttpSecurity> oauth2,
      AuthenticationEntryPoint entryPoint, boolean customized) {
    if (entryPoint != null) {
      oauth2.authenticationEntryPoint(refusals.counting(entryPoint));
    } else if (!customized) {
      // The entry point the configurer uses by itself.
      oauth2.authenticationEntryPoint(
          refusals.counting(new BearerTokenAuthenticationEntryPoint()));
    }
  }

  /** Whether the application has configured this builder's resource server already. */
  public static boolean isCustomized(HttpSecurity http) {
    return http.getConfigurer(OAuth2ResourceServerConfigurer.class) != null;
  }

  private static TokenOutcomes outcomes(ResolvedIssuer issuer, RequestTally tally) {
    return new TokenOutcomes(tally, issuer.name(), JwtDecoderFactory.audienceValidator(issuer));
  }

  private static AuthenticationManager authenticationManager(ResolvedIssuer issuer,
      JwtDecoder issuerDecoder) {
    JwtAuthenticationProvider provider = new JwtAuthenticationProvider(issuerDecoder);
    provider.setJwtAuthenticationConverter(converterFor(issuer));
    return new ProviderManager(provider);
  }

  private static Converter<Jwt, AbstractAuthenticationToken> converterFor(ResolvedIssuer issuer) {
    return new ServletJwtPrincipalConverter(
        issuer.userClaim(),
        issuer.fallbackUserClaims(),
        new GrantedAuthoritiesConverter(issuer.authoritiesClaim()));
  }
}
