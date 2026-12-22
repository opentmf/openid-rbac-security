package org.opentmf.security.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.opentmf.security.config.AccessRuleBindingAutoConfiguration;
import org.opentmf.security.config.JwksAutoConfiguration;
import org.opentmf.security.config.ServletJwtAutoConfiguration;
import org.opentmf.security.config.ServletSecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

/**
 * How the scope settings bind: from a configuration file and, because deployments set claim names
 * and rules that way, from environment variables.
 */
class AccessRuleBindingTest {

  @Test
  void aConfigurationWithoutTheNewProperties_bindsToTodaysBehaviour() {
    OpenTmfSecurityProperties properties = bind(Map.of(
        "opentmf.security.secure-endpoints[0].method", "GET",
        "opentmf.security.secure-endpoints[0].path", "/orders/**",
        "opentmf.security.secure-endpoints[0].roles", "read, admin"));

    assertThat(properties.getScopeClaim()).isNull();
    assertThat(properties.getRolesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getScopesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getManagement().getRolesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getManagement().getScopesMatch()).isEqualTo(Match.ANY);
    SecureEndpoint rule = properties.getSecureEndpoints().get(0);
    assertThat(rule.getRoles()).containsExactly("read", "admin");
    assertThat(rule.getScopes()).isEmpty();
    assertThat(rule.getRolesMatch()).isNull();
    assertThat(rule.getScopesMatch()).isNull();
  }

  @Test
  void theScopeSettings_bindFromAConfigurationFile() {
    Map<String, String> source = new LinkedHashMap<>();
    source.put("opentmf.security.scope-claim", "scope");
    source.put("opentmf.security.roles-match", "all");
    source.put("opentmf.security.scopes-match", "any");
    source.put("opentmf.security.issuers[0].issuer", "https://login.example.test/tenant/v2.0");
    source.put("opentmf.security.issuers[0].jwk-set-uri", "classpath:jwk-set.json");
    source.put("opentmf.security.issuers[0].scope-claim", "scp");
    source.put("opentmf.security.secure-endpoints[0].method", "DELETE");
    source.put("opentmf.security.secure-endpoints[0].path", "/orders/*");
    source.put("opentmf.security.secure-endpoints[0].roles[0]", "write");
    source.put("opentmf.security.secure-endpoints[0].roles[1]", "auditor");
    source.put("opentmf.security.secure-endpoints[0].roles-match", "any");
    source.put("opentmf.security.secure-endpoints[0].scopes[0]", "orders.write");
    source.put("opentmf.security.secure-endpoints[0].scopes[1]", "orders.delete");
    source.put("opentmf.security.secure-endpoints[0].scopes-match", "all");
    source.put("opentmf.security.secure-endpoints[1].method", "POST");
    source.put("opentmf.security.secure-endpoints[1].path", "/orders/import");
    source.put("opentmf.security.secure-endpoints[1].scopes", "orders.import");
    source.put("opentmf.security.management.roles-match", "any");
    source.put("opentmf.security.management.scopes-match", "all");
    source.put("opentmf.security.management.secure-endpoints[0].method", "GET");
    source.put("opentmf.security.management.secure-endpoints[0].path", "/actuator/metrics");
    source.put("opentmf.security.management.secure-endpoints[0].scopes", "ops.read, ops.write");

    OpenTmfSecurityProperties properties = bind(source);

    assertThat(properties.getScopeClaim()).isEqualTo("scope");
    assertThat(properties.getRolesMatch()).isEqualTo(Match.ALL);
    assertThat(properties.getScopesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getIssuers().get(0).getScopeClaim()).isEqualTo("scp");
    SecureEndpoint delete = properties.getSecureEndpoints().get(0);
    assertThat(delete.getRoles()).containsExactly("write", "auditor");
    assertThat(delete.getRolesMatch()).isEqualTo(Match.ANY);
    assertThat(delete.getScopes()).containsExactly("orders.write", "orders.delete");
    assertThat(delete.getScopesMatch()).isEqualTo(Match.ALL);
    SecureEndpoint scopeOnly = properties.getSecureEndpoints().get(1);
    assertThat(scopeOnly.getRoles()).isEmpty();
    assertThat(scopeOnly.getScopes()).containsExactly("orders.import");
    assertThat(properties.getManagement().getRolesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getManagement().getScopesMatch()).isEqualTo(Match.ALL);
    assertThat(properties.getManagement().getSecureEndpoints().get(0).getScopes())
        .containsExactly("ops.read", "ops.write");
  }

  /**
   * The names a deployment actually sets: claim names per environment, and a rule's scopes
   * through the indexed form.
   */
  @Test
  void theScopeSettings_bindFromEnvironmentVariables() {
    Map<String, Object> environment = new LinkedHashMap<>();
    environment.put("OPENTMF_SECURITY_SCOPE_CLAIM", "scope");
    environment.put("OPENTMF_SECURITY_ROLES_MATCH", "ALL");
    environment.put("OPENTMF_SECURITY_SCOPES_MATCH", "all");
    environment.put("OPENTMF_SECURITY_ISSUERS_0_ISSUER", "https://login.example.test/tenant/v2.0");
    environment.put("OPENTMF_SECURITY_ISSUERS_0_JWK_SET_URI", "classpath:jwk-set.json");
    environment.put("OPENTMF_SECURITY_ISSUERS_0_SCOPE_CLAIM", "scp");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_METHOD", "POST");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_PATH", "/orders");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_ROLES_0", "write");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_ROLES_MATCH", "ANY");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_SCOPES_0", "orders.write");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_SCOPES_1", "orders.audit");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_0_SCOPES_MATCH", "ANY");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_1_METHOD", "GET");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_1_PATH", "/orders");
    environment.put("OPENTMF_SECURITY_SECURE_ENDPOINTS_1_SCOPES", "orders.read,orders.audit");
    environment.put("OPENTMF_SECURITY_MANAGEMENT_ROLES_MATCH", "all");
    environment.put("OPENTMF_SECURITY_MANAGEMENT_SCOPES_MATCH", "ALL");

    OpenTmfSecurityProperties properties = new Binder(ConfigurationPropertySources.from(
        new SystemEnvironmentPropertySource(
            StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, environment)))
        .bind(OpenTmfSecurityProperties.PREFIX, Bindable.of(OpenTmfSecurityProperties.class))
        .get();

    assertThat(properties.getScopeClaim()).isEqualTo("scope");
    assertThat(properties.getRolesMatch()).isEqualTo(Match.ALL);
    assertThat(properties.getScopesMatch()).isEqualTo(Match.ALL);
    assertThat(properties.getIssuers().get(0).getScopeClaim()).isEqualTo("scp");
    SecureEndpoint post = properties.getSecureEndpoints().get(0);
    assertThat(post.getRoles()).containsExactly("write");
    assertThat(post.getRolesMatch()).isEqualTo(Match.ANY);
    assertThat(post.getScopes()).containsExactly("orders.write", "orders.audit");
    assertThat(post.getScopesMatch()).isEqualTo(Match.ANY);
    assertThat(properties.getSecureEndpoints().get(1).getScopes())
        .containsExactly("orders.read", "orders.audit");
    assertThat(properties.getManagement().getRolesMatch()).isEqualTo(Match.ALL);
    assertThat(properties.getManagement().getScopesMatch()).isEqualTo(Match.ALL);
  }

  @ParameterizedTest
  @CsvSource({"any, ANY", "ANY, ANY", "Any, ANY", "all, ALL", "ALL, ALL", "All, ALL"})
  void aMatchSetting_bindsInAnyCase(String configured, Match expected) {
    OpenTmfSecurityProperties properties = bind(Map.of(
        "opentmf.security.roles-match", configured,
        "opentmf.security.management.scopes-match", configured));

    assertThat(properties.getRolesMatch()).isEqualTo(expected);
    assertThat(properties.getManagement().getScopesMatch()).isEqualTo(expected);
  }

  @ParameterizedTest
  @CsvSource({
      "opentmf.security.roles-match, some",
      "opentmf.security.scopes-match, both",
      "opentmf.security.management.roles-match, none",
      "opentmf.security.secure-endpoints[0].scopes-match, or"})
  void aMatchSettingThatIsNeitherAnyNorAll_failsToBind(String property, String value) {
    Map<String, String> source = Map.of(property, value);

    assertThatThrownBy(() -> bind(source))
        .isInstanceOf(BindException.class)
        .hasMessageContaining(property);
  }

  /**
   * The rule checks reach a real application through Boot's own validation of the bound
   * properties, with the rule named in what the deployer reads.
   */
  @Test
  void aRuleThatCannotTakeEffect_stopsARealApplication_withTheRuleNamed() {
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
            "opentmf.security.secure-endpoints[0].path=/orders/{id}",
            "opentmf.security.secure-endpoints[0].scopes=read write")
        .run(context -> {
          assertThat(context).hasFailed();
          assertThat(context.getStartupFailure())
              .hasStackTraceContaining("on field 'secureEndpoints[0].scopes'")
              .hasStackTraceContaining("GET /orders/{id}: scope 'read write' contains whitespace");
        });
  }

  private static OpenTmfSecurityProperties bind(Map<String, String> source) {
    return new Binder(new MapConfigurationPropertySource(source))
        .bind(OpenTmfSecurityProperties.PREFIX, Bindable.of(OpenTmfSecurityProperties.class))
        .get();
  }
}
