package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.opentmf.security.model.EndpointMethod;
import org.opentmf.security.model.IssuerProperties;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.opentmf.security.model.SecureEndpoint;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;

/**
 * A rule that names scopes while no trusted issuer has a scope claim could never be satisfied by
 * any token. That is a mistake to stop at startup, not an endpoint to leave closed in silence.
 */
class ScopeRuleGuardTest {

  private static final Resource JWK_SET = new ClassPathResource("jwk-set.json");

  @Test
  void aMainPortRuleWithScopes_andNoScopeClaimAnywhere_failsStartup_withTheRuleNamed() {
    OpenTmfSecurityProperties properties = singleIssuer(null);
    properties.setSecureEndpoints(List.of(
        rule("GET", "/orders", "read"),
        scopeRule("POST", "/orders/import", "orders.import")));

    ScopeRuleGuard guard = new ScopeRuleGuard(properties);

    assertThatThrownBy(guard::afterPropertiesSet)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("opentmf.security.secure-endpoints[1]")
        .hasMessageContaining("POST /orders/import")
        .hasMessageContaining("opentmf.security.scope-claim");
  }

  @Test
  void aManagementPortRuleWithScopes_andNoScopeClaimAnywhere_failsStartupToo() {
    OpenTmfSecurityProperties properties = singleIssuer(null);
    properties.getManagement().setSecureEndpoints(
        List.of(scopeRule("GET", "/actuator/metrics", "ops.read")));

    ScopeRuleGuard guard = new ScopeRuleGuard(properties);

    assertThatThrownBy(guard::afterPropertiesSet)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("opentmf.security.management.secure-endpoints[0]")
        .hasMessageContaining("GET /actuator/metrics");
  }

  @Test
  void multiIssuerMode_withNoIssuerReadingScopes_failsStartup() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(issuer("one", null), issuer("two", null)));
    properties.setSecureEndpoints(List.of(scopeRule("GET", "/orders", "orders.read")));

    ScopeRuleGuard guard = new ScopeRuleGuard(properties);

    assertThatThrownBy(guard::afterPropertiesSet)
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("issuers[].scope-claim");
  }

  @Test
  void oneIssuerWithAScopeClaim_isEnoughToStart() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(issuer("one", null), issuer("two", "scp")));
    properties.setSecureEndpoints(List.of(scopeRule("GET", "/orders", "orders.read")));

    assertThatCode(() -> new ScopeRuleGuard(properties).afterPropertiesSet())
        .doesNotThrowAnyException();
  }

  @Test
  void theTopLevelScopeClaim_isEnoughToStart_inEitherMode() {
    OpenTmfSecurityProperties single = singleIssuer("scope");
    single.setSecureEndpoints(List.of(scopeRule("GET", "/orders", "orders.read")));
    OpenTmfSecurityProperties multi = new OpenTmfSecurityProperties();
    multi.setScopeClaim("scope");
    multi.setIssuers(List.of(issuer("one", null)));
    multi.getManagement().setSecureEndpoints(
        List.of(scopeRule("GET", "/actuator/metrics", "ops.read")));

    assertThatCode(() -> new ScopeRuleGuard(single).afterPropertiesSet())
        .doesNotThrowAnyException();
    assertThatCode(() -> new ScopeRuleGuard(multi).afterPropertiesSet())
        .doesNotThrowAnyException();
  }

  /** No configuration that started before scopes existed can be stopped by this guard. */
  @Test
  void aConfigurationWithoutScopeRules_alwaysStarts() {
    OpenTmfSecurityProperties properties = singleIssuer(null);
    properties.setSecureEndpoints(List.of(rule("GET", "/orders", "read")));
    properties.getManagement().setSecureEndpoints(
        List.of(rule("GET", "/actuator/metrics", "ops")));

    assertThatCode(() -> new ScopeRuleGuard(properties).afterPropertiesSet())
        .doesNotThrowAnyException();
    assertThatCode(() -> new ScopeRuleGuard(singleIssuer(null)).afterPropertiesSet())
        .doesNotThrowAnyException();
  }

  /** A claim nobody's rule uses is no mistake: claim settings are shared across services. */
  @Test
  void aScopeClaimWithNoRuleNamingScopes_starts() {
    OpenTmfSecurityProperties properties = singleIssuer("scope");
    properties.setSecureEndpoints(List.of(rule("GET", "/orders", "read")));

    assertThatCode(() -> new ScopeRuleGuard(properties).afterPropertiesSet())
        .doesNotThrowAnyException();
  }

  /** The guard only protects what it is wired into, lazy initialization included. */
  @Test
  void theAutoConfiguration_stopsARealApplication_evenWhenBeansAreLazy() {
    new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(
            AccessRuleBindingAutoConfiguration.class,
            WebMvcAutoConfiguration.class,
            JwksAutoConfiguration.class,
            ServletJwtAutoConfiguration.class,
            ServletSecurityAutoConfiguration.class))
        .withPropertyValues(
            "spring.main.lazy-initialization=true",
            "opentmf.security.jwk-set-uri=classpath:jwk-set.json",
            "opentmf.security.secure-endpoints[0].method=GET",
            "opentmf.security.secure-endpoints[0].path=/orders",
            "opentmf.security.secure-endpoints[0].scopes=orders.read")
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure())
              .rootCause()
              .hasMessageContaining("GET /orders")
              .hasMessageContaining("scope-claim");
        });
  }

  @Test
  void theAutoConfiguration_startsARealApplication_onceAScopeClaimIsNamed() {
    new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(
            AccessRuleBindingAutoConfiguration.class,
            WebMvcAutoConfiguration.class,
            JwksAutoConfiguration.class,
            ServletJwtAutoConfiguration.class,
            ServletSecurityAutoConfiguration.class))
        .withPropertyValues(
            "opentmf.security.jwk-set-uri=classpath:jwk-set.json",
            "opentmf.security.scope-claim=scope",
            "opentmf.security.secure-endpoints[0].method=GET",
            "opentmf.security.secure-endpoints[0].path=/orders",
            "opentmf.security.secure-endpoints[0].scopes=orders.read")
        .run(context -> assertThat(context).hasNotFailed());
  }

  /**
   * An application that switches the library off excludes its auto-configurations. One that leaves
   * only this one in place has no security properties to check and starts, as on 3.3.0.
   */
  @Test
  void theAutoConfigurationOnItsOwn_bindsNoSecurityProperties_andStarts() {
    new WebApplicationContextRunner()
        .withConfiguration(AutoConfigurations.of(AccessRuleBindingAutoConfiguration.class))
        .run(context -> assertThat(context)
            .hasNotFailed()
            .doesNotHaveBean(OpenTmfSecurityProperties.class));
  }

  private static OpenTmfSecurityProperties singleIssuer(String scopeClaim) {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setJwkSetUri(JWK_SET);
    properties.setScopeClaim(scopeClaim);
    return properties;
  }

  private static IssuerProperties issuer(String name, String scopeClaim) {
    IssuerProperties issuer = new IssuerProperties();
    issuer.setName(name);
    issuer.setIssuer("https://" + name + ".example.test/realms/main");
    issuer.setJwkSetUri(JWK_SET);
    issuer.setScopeClaim(scopeClaim);
    return issuer;
  }

  private static SecureEndpoint rule(String method, String path, String role) {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setMethod(EndpointMethod.valueOf(method));
    rule.setPath(path);
    rule.setRoles(new String[] {role});
    return rule;
  }

  private static SecureEndpoint scopeRule(String method, String path, String scope) {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setMethod(EndpointMethod.valueOf(method));
    rule.setPath(path);
    rule.setScopes(List.of(scope));
    return rule;
  }
}
