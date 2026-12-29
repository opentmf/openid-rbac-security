package org.opentmf.security.config;

import static org.opentmf.security.config.CommonConfig.resolveIssuers;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.opentmf.security.jwks.TrustedIssuerKeys;
import org.opentmf.security.jwt.CompositeReactiveJwtDecoder;
import org.opentmf.security.jwt.GrantedAuthoritiesConverter;
import org.opentmf.security.jwt.ReactiveJwtPrincipalConverter;
import org.opentmf.security.metrics.ReactiveRefusals;
import org.opentmf.security.metrics.RequestTally;
import org.opentmf.security.metrics.TokenOutcomes;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.springframework.context.ApplicationContext;
import org.springframework.core.ResolvableType;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.authentication.ReactiveAuthenticationManagerResolver;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity.OAuth2ResourceServerSpec;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerReactiveAuthenticationManagerResolver;
import org.springframework.security.oauth2.server.resource.authentication.JwtReactiveAuthenticationManager;
import org.springframework.security.oauth2.server.resource.web.server.BearerTokenServerAuthenticationEntryPoint;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Reactive twin of {@link ServletJwtSupport}: same single-issuer / multi-issuer branch, same
 * per-issuer claim mapping, expressed with the reactive types.
 *
 * @author Gokhan Demir
 */
@Slf4j
public class ReactiveJwtSupport {

  private final ReactiveAuthenticationManagerResolver<ServerWebExchange>
      authenticationManagerResolver;
  private final Converter<Jwt, Mono<? extends AbstractAuthenticationToken>> authenticationConverter;

  /**
   * The decoder bean exposed to consumers injecting {@link ReactiveJwtDecoder}. In
   * multi-issuer mode this routes by {@code iss}.
   */
  @Getter
  private final ReactiveJwtDecoder decoder;

  /** The decoder of single-issuer mode as the chains use it, or {@code null}. */
  private final ReactiveJwtDecoder countedDecoder;

  /**
   * Counts what the chains refuse. Both ports wrap their entry point and their denied handler
   * with it.
   */
  @Getter
  private final ReactiveRefusals refusals;

  /**
   * Reads the scopes of a validated token from its own issuer's scope claim, for the rules that
   * name scopes. Built from the same resolved issuers as the decoders, so the main-port and the
   * management-port chain read them identically.
   */
  @Getter
  private final TokenScopes tokenScopes;

  /** Builds a support whose requests are counted into a tally of its own, which no meter reads. */
  public ReactiveJwtSupport(OpenTmfSecurityProperties properties, TrustedIssuerKeys keys) {
    this(properties, keys, new RequestTally(keys.names()));
  }

  /**
   * Builds the validation both chains share.
   *
   * @param tally counts the requests of both chains; the exposed {@link #getDecoder() decoder} is
   *     for the application's own use and is not counted
   */
  public ReactiveJwtSupport(
      OpenTmfSecurityProperties properties, TrustedIssuerKeys keys, RequestTally tally) {
    List<ResolvedIssuer> issuers = resolveIssuers(properties);
    this.tokenScopes = TokenScopes.from(issuers);
    this.refusals = new ReactiveRefusals(tally, tokenScopes::configuredIssuer);
    if (issuers.size() == 1 && !issuers.get(0).pinsIssuer()) {
      ResolvedIssuer single = issuers.get(0);
      this.decoder = JwtDecoderFactory.reactiveDecoder(single, keys.forIssuer(0, single));
      this.countedDecoder = refusals.counting(decoder, outcomes(single, tally));
      this.authenticationConverter = converterFor(single);
      this.authenticationManagerResolver = null;
      return;
    }
    Map<String, ReactiveJwtDecoder> decoders = new LinkedHashMap<>();
    Map<String, ReactiveAuthenticationManager> managers = new LinkedHashMap<>();
    for (int i = 0; i < issuers.size(); i++) {
      ResolvedIssuer issuer = issuers.get(i);
      ReactiveJwtDecoder issuerDecoder =
          JwtDecoderFactory.reactiveDecoder(issuer, keys.forIssuer(i, issuer));
      decoders.put(issuer.issuer(), issuerDecoder);
      managers.put(issuer.issuer(), authenticationManager(
          issuer, refusals.counting(issuerDecoder, outcomes(issuer, tally))));
      log.info("Trusting JWT issuer '{}' ({}), roles from claim '{}'{}, principal from claim"
              + " '{}', audience validation {}.",
          issuer.name(), issuer.issuer(), issuer.authoritiesClaim(),
          tokenScopes.describe(issuer), issuer.userClaim(),
          issuer.audiences().isEmpty() ? "disabled" : "restricted to " + issuer.audiences());
    }
    this.decoder = new CompositeReactiveJwtDecoder(decoders);
    this.countedDecoder = null;
    this.authenticationConverter = null;
    this.authenticationManagerResolver = new JwtIssuerReactiveAuthenticationManagerResolver(
        issuer -> Mono.justOrEmpty(managers.get(issuer)));
  }

  /**
   * Applies token validation to a reactive resource-server spec — the single place that
   * decides between the single-issuer and multi-issuer wiring.
   */
  public void apply(OAuth2ResourceServerSpec oauth2) {
    if (authenticationManagerResolver != null) {
      oauth2.authenticationManagerResolver(authenticationManagerResolver);
    } else {
      oauth2.jwt(jwt -> jwt.jwtDecoder(countedDecoder)
          .jwtAuthenticationConverter(authenticationConverter));
    }
  }

  /**
   * Has the chain count what its entry point answers, without ever taking the place of an entry
   * point the application chose; see {@link ServletJwtSupport#countEntryPoint}. This stack's
   * builder does not tell whether its resource server was configured, so any {@code Customizer}
   * bean that could have done it counts as one that did.
   *
   * @param entryPoint the application's entry point bean, or {@code null}
   * @param context the context the chain's builder comes from
   */
  public void countEntryPoint(OAuth2ResourceServerSpec oauth2,
      ServerAuthenticationEntryPoint entryPoint, ApplicationContext context) {
    if (entryPoint != null) {
      oauth2.authenticationEntryPoint(refusals.counting(entryPoint));
    } else if (!hasCustomizerOf(ServerHttpSecurity.class, context)
        && !hasCustomizerOf(OAuth2ResourceServerSpec.class, context)) {
      // The entry point the spec uses by itself.
      oauth2.authenticationEntryPoint(
          refusals.counting(new BearerTokenServerAuthenticationEntryPoint()));
    }
  }

  /** Looks the beans up as Spring Security does when it applies them. */
  private static boolean hasCustomizerOf(Class<?> customized, ApplicationContext context) {
    return context
        .getBeanProvider(ResolvableType.forClassWithGenerics(Customizer.class, customized))
        .stream().findAny().isPresent();
  }

  private static TokenOutcomes outcomes(ResolvedIssuer issuer, RequestTally tally) {
    return new TokenOutcomes(tally, issuer.name(), JwtDecoderFactory.audienceValidator(issuer));
  }

  private static ReactiveAuthenticationManager authenticationManager(ResolvedIssuer issuer,
      ReactiveJwtDecoder issuerDecoder) {
    JwtReactiveAuthenticationManager manager = new JwtReactiveAuthenticationManager(issuerDecoder);
    manager.setJwtAuthenticationConverter(converterFor(issuer));
    return manager;
  }

  private static Converter<Jwt, Mono<? extends AbstractAuthenticationToken>> converterFor(
      ResolvedIssuer issuer) {
    return new ReactiveJwtPrincipalConverter(
        issuer.userClaim(),
        issuer.fallbackUserClaims(),
        new GrantedAuthoritiesConverter(issuer.authoritiesClaim()));
  }
}
