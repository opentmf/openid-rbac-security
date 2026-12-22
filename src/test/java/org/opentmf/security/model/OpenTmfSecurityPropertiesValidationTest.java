package org.opentmf.security.model;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestInstance.Lifecycle;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;

/**
 * The declaration of trust is the one thing a deployer cannot get silently wrong: a service that
 * trusts nothing, trusts two contradictory things, or routes ambiguously must fail to boot
 * rather than start and behave unexpectedly. These pin those rules.
 *
 * @author Gokhan Demir
 */
@TestInstance(Lifecycle.PER_CLASS)
class OpenTmfSecurityPropertiesValidationTest {

  private static final Resource JWK_SET = new ClassPathResource("jwk-set.json");

  private ValidatorFactory factory;
  private Validator validator;

  @BeforeAll
  void setUp() {
    factory = Validation.buildDefaultValidatorFactory();
    validator = factory.getValidator();
  }

  @AfterAll
  void tearDown() {
    factory.close();
  }

  @Test
  void singleIssuerConfiguration_isValid() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setJwkSetUri(JWK_SET);

    assertThat(validator.validate(properties)).isEmpty();
  }

  @Test
  void multiIssuerConfiguration_isValid() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(
        issuer("entra", "https://login.microsoftonline.com/tenant/v2.0"),
        issuer("keycloak", "https://keycloak.test/realms/dnms")));

    assertThat(validator.validate(properties)).isEmpty();
  }

  @Test
  void noTrustDeclaredAtAll_isRejected() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();

    assertThat(messages(properties)).anyMatch(message -> message.contains("exactly one"));
  }

  @Test
  void bothTrustStylesDeclared_isRejected() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setJwkSetUri(JWK_SET);
    properties.setIssuers(List.of(issuer("entra", "https://login.microsoftonline.com/t/v2.0")));

    assertThat(messages(properties)).anyMatch(message -> message.contains("exactly one"));
  }

  @Test
  void duplicateIssuerValue_isRejected() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(
        issuer("first", "https://same.test/realms/dnms"),
        issuer("second", "https://same.test/realms/dnms")));

    assertThat(messages(properties)).anyMatch(message -> message.contains("issuer must be unique"));
  }

  @Test
  void duplicateIssuerName_isRejected() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(
        issuer("same-name", "https://one.test/realms/dnms"),
        issuer("same-name", "https://two.test/realms/dnms")));

    assertThat(messages(properties)).anyMatch(message -> message.contains("name must be unique"));
  }

  @Test
  void blankIssuerNames_doNotCountAsDuplicates() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setIssuers(List.of(
        issuer(null, "https://one.test/realms/dnms"),
        issuer(null, "https://two.test/realms/dnms")));

    assertThat(validator.validate(properties)).isEmpty();
  }

  @Test
  void issuerEntryWithoutIssuerOrKeys_isRejected() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    IssuerProperties incomplete = new IssuerProperties();
    incomplete.setName("incomplete");
    properties.setIssuers(List.of(incomplete));

    assertThat(validator.validate(properties)).hasSizeGreaterThanOrEqualTo(2);
  }

  // ------------------------------------------------------------------ access rules

  @Test
  void aRuleWithRolesOnly_isValid_asItAlwaysWas() {
    assertThat(validator.validate(withRule(rule("GET", "/orders/**", roles("read", "admin")))))
        .isEmpty();
  }

  @Test
  void aRuleWithScopesOnly_isValid() {
    SecureEndpoint rule = rule("POST", "/orders/import", null);
    rule.setScopes(List.of("orders.import"));

    assertThat(validator.validate(withRule(rule))).isEmpty();
  }

  @Test
  void aRuleWithRolesScopesAndBothMatchSettings_isValid() {
    SecureEndpoint rule = rule("DELETE", "/orders/*", roles("write", "auditor"));
    rule.setRolesMatch(Match.ALL);
    rule.setScopes(List.of("orders.write", "orders.delete"));
    rule.setScopesMatch(Match.ALL);

    assertThat(validator.validate(withRule(rule))).isEmpty();
  }

  @Test
  void aRuleThatNamesNeitherRolesNorScopes_isRejected_withTheRuleNamed() {
    SecureEndpoint noRoles = rule("POST", "/orders", null);
    SecureEndpoint emptyRoles = rule("PUT", "/orders/{id}", roles());

    assertThat(violation(withRule(noRoles), "secureEndpoints[0].roles"))
        .contains("POST /orders").contains("roles").contains("scopes");
    assertThat(violation(withRule(emptyRoles), "secureEndpoints[0].roles"))
        .contains("PUT /orders/{id}");
  }

  @Test
  void aScopeThatContainsWhitespace_isRejected_withTheRuleAndTheScopeNamed() {
    SecureEndpoint rule = rule("GET", "/orders/{id}", null);
    rule.setScopes(List.of("orders.read", "read write"));

    assertThat(violation(withRule(rule), "secureEndpoints[0].scopes"))
        .contains("GET /orders/{id}")
        .contains("'read write'")
        .contains("RFC 6749");
  }

  @Test
  void aBlankOrMissingScope_isRejected() {
    SecureEndpoint blank = rule("GET", "/orders", null);
    blank.setScopes(List.of(" "));
    SecureEndpoint missing = rule("GET", "/orders", null);
    missing.setScopes(Arrays.asList("orders.read", null));

    assertThat(violation(withRule(blank), "secureEndpoints[0].scopes")).contains("blank");
    assertThat(violation(withRule(missing), "secureEndpoints[0].scopes")).contains("blank");
  }

  @Test
  void aMatchSettingWithNoListToApplyTo_isRejected() {
    SecureEndpoint scopesMatchOnly = rule("GET", "/orders", roles("read"));
    scopesMatchOnly.setScopesMatch(Match.ALL);
    SecureEndpoint rolesMatchOnly = rule("GET", "/orders", null);
    rolesMatchOnly.setScopes(List.of("orders.read"));
    rolesMatchOnly.setRolesMatch(Match.ANY);

    assertThat(violation(withRule(scopesMatchOnly), "secureEndpoints[0].scopesMatch"))
        .contains("GET /orders").contains("scopes-match").contains("no scopes");
    assertThat(violation(withRule(rolesMatchOnly), "secureEndpoints[0].rolesMatch"))
        .contains("GET /orders").contains("roles-match").contains("no roles");
  }

  @Test
  void theManagementSection_holdsItsRulesToTheSameChecks() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setJwkSetUri(JWK_SET);
    SecureEndpoint neither = rule("GET", "/actuator/metrics", null);
    SecureEndpoint whitespace = rule("GET", "/actuator/env", null);
    whitespace.setScopes(List.of("ops read"));
    SecureEndpoint orphanMatch = rule("GET", "/actuator/beans", roles("ops"));
    orphanMatch.setScopesMatch(Match.ANY);
    properties.getManagement().setSecureEndpoints(List.of(neither, whitespace, orphanMatch));

    assertThat(violation(properties, "management.secureEndpoints[0].roles"))
        .contains("GET /actuator/metrics");
    assertThat(violation(properties, "management.secureEndpoints[1].scopes"))
        .contains("'ops read'");
    assertThat(violation(properties, "management.secureEndpoints[2].scopesMatch"))
        .contains("GET /actuator/beans");
  }

  /** A rule that also lacks its method is still named, by what it has. */
  @Test
  void aRuleWithoutAMethod_isStillNamedInTheMessage() {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setPath("/orders");

    assertThat(violation(withRule(rule), "secureEndpoints[0].roles")).contains("/orders");
  }

  /** A path pattern is full of braces; none of them may be read as a message expression. */
  @Test
  void aPathWithBracesAndDollarSigns_isQuotedVerbatimInTheMessage() {
    SecureEndpoint rule = rule("GET", "/orders/{id:\\d+}/${x}", null);

    assertThat(violation(withRule(rule), "secureEndpoints[0].roles"))
        .contains("GET /orders/{id:\\d+}/${x}");
  }

  private String violation(OpenTmfSecurityProperties properties, String propertyPath) {
    return validator.validate(properties).stream()
        .filter(violation -> violation.getPropertyPath().toString().equals(propertyPath))
        .map(ConstraintViolation::getMessage)
        .findFirst()
        .orElseThrow(() -> new AssertionError("No violation at " + propertyPath + " among "
            + validator.validate(properties)));
  }

  private static OpenTmfSecurityProperties withRule(SecureEndpoint rule) {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setJwkSetUri(JWK_SET);
    properties.setSecureEndpoints(List.of(rule));
    return properties;
  }

  private static SecureEndpoint rule(String method, String path, String[] roles) {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setMethod(EndpointMethod.valueOf(method));
    rule.setPath(path);
    if (roles != null) {
      rule.setRoles(roles);
    }
    return rule;
  }

  private static String[] roles(String... roles) {
    return roles;
  }

  private Set<String> messages(OpenTmfSecurityProperties properties) {
    return validator.validate(properties).stream()
        .map(ConstraintViolation::getMessage)
        .collect(Collectors.toSet());
  }

  private static IssuerProperties issuer(String name, String issuer) {
    IssuerProperties properties = new IssuerProperties();
    properties.setName(name);
    properties.setIssuer(issuer);
    properties.setJwkSetUri(JWK_SET);
    return properties;
  }
}
