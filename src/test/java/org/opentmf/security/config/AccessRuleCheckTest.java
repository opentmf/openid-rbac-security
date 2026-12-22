package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.opentmf.security.model.EndpointMethod;
import org.opentmf.security.model.Match;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.opentmf.security.model.SecureEndpoint;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

/**
 * One rule decided for one caller, the same on both stacks, and what a section says about itself
 * at startup.
 */
class AccessRuleCheckTest {

  private static final Instant FIXED_NOW = Instant.parse("2026-01-01T12:00:00Z");
  private static final String KEYCLOAK = "https://keycloak.test/realms/one";

  private static final TokenScopes SCOPES = TokenScopes.from(List.of(new ResolvedIssuer(
      "keycloak", KEYCLOAK, new ClassPathResource("jwk-set.json"), "sub", List.of(), "groups",
      List.of(), null, "scope")));

  private ListAppender<ILoggingEvent> appender;
  private Logger checkLogger;
  private Level levelBefore;

  @BeforeEach
  void captureLogs() {
    checkLogger = (Logger) LoggerFactory.getLogger(AccessRuleCheck.class);
    levelBefore = checkLogger.getLevel();
    appender = new ListAppender<>();
    appender.start();
    checkLogger.addAppender(appender);
  }

  @AfterEach
  void releaseLogs() {
    checkLogger.detachAppender(appender);
    checkLogger.setLevel(levelBefore);
    appender.stop();
  }

  // ------------------------------------------------------------------ deciding

  @Test
  void aRuleWithRolesAndScopes_needsBothFromTheCaller() {
    AccessRuleCheck check = mainPortCheck(rule("POST", "/orders", roles("write"), "orders.write"));

    assertThat(check.grants(caller(List.of("write"), "orders.write other"))).isTrue();
    assertThat(check.grants(caller(List.of("write"), "other"))).isFalse();
    assertThat(check.grants(caller(List.of("read"), "orders.write"))).isFalse();
    assertThat(check.grants(caller(List.of("write"), null))).isFalse();
  }

  @Test
  void noAuthentication_orOneThatIsNotAuthenticated_isRefused() {
    AccessRuleCheck check = mainPortCheck(rule("GET", "/orders", roles("read"), "orders.read"));
    Authentication unauthenticated =
        UsernamePasswordAuthenticationToken.unauthenticated("user", "secret");

    assertThat(check.grants(null)).isFalse();
    assertThat(check.grants(unauthenticated)).isFalse();
  }

  @Test
  void anAnonymousCaller_isRefusedByARuleThatNamesScopes() {
    AccessRuleCheck check = mainPortCheck(rule("GET", "/orders", null, "orders.read"));
    Authentication anonymous = new AnonymousAuthenticationToken(
        "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

    assertThat(check.grants(anonymous)).isFalse();
  }

  @Test
  void aCallerWithoutAJwt_holdsItsRoles_andNoScopes() {
    Authentication password = UsernamePasswordAuthenticationToken.authenticated(
        "user", "secret", AuthorityUtils.createAuthorityList("write", "auditor", "orders.write"));
    SecureEndpoint allRoles = rule("DELETE", "/orders/*", roles("write", "auditor"), null);
    allRoles.setRolesMatch(Match.ALL);

    assertThat(mainPortCheck(allRoles).grants(password)).isTrue();
    assertThat(mainPortCheck(rule("POST", "/orders", roles("write"), "orders.write"))
        .grants(password)).isFalse();
  }

  // ------------------------------------------------------------------ resolving a section

  @Test
  void theMainPortChecks_resolveEachRuleAgainstTheMainDefaults_inOrder() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setRolesMatch(Match.ALL);
    SecureEndpoint first = rule("GET", "/orders", roles("read", "admin"), null);
    SecureEndpoint second = rule("POST", "/orders", roles("write", "admin"), null);
    second.setRolesMatch(Match.ANY);
    properties.setSecureEndpoints(List.of(first, second));
    properties.getManagement().setRolesMatch(Match.ANY);

    List<AccessRuleCheck> checks = AccessRuleCheck.forMainPort(properties, SCOPES);

    assertThat(checks).hasSize(2);
    assertThat(checks.get(0).endpoint()).isSameAs(first);
    assertThat(checks.get(0).requirement().rolesMatch()).isEqualTo(Match.ALL);
    assertThat(checks.get(1).endpoint()).isSameAs(second);
    assertThat(checks.get(1).requirement().isAnyRoleOnly()).isTrue();
  }

  @Test
  void theManagementPortChecks_resolveAgainstTheManagementDefaults() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setScopesMatch(Match.ANY);
    properties.getManagement().setScopesMatch(Match.ALL);
    properties.getManagement().setSecureEndpoints(
        List.of(rule("GET", "/actuator/metrics", null, "ops.read", "ops.audit")));

    List<AccessRuleCheck> checks =
        AccessRuleCheck.forManagementPort(properties.getManagement(), SCOPES);

    assertThat(checks).hasSize(1);
    assertThat(checks.get(0).requirement().scopesMatch()).isEqualTo(Match.ALL);
    assertThat(checks.get(0).grants(caller(List.of(), "ops.read"))).isFalse();
    assertThat(checks.get(0).grants(caller(List.of(), "ops.read ops.audit"))).isTrue();
  }

  // ------------------------------------------------------------------ the startup line

  @Test
  void aSectionOfRoleRulesUnderAny_saysNothingAtStartup_asBefore() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setSecureEndpoints(List.of(rule("GET", "/orders", roles("read", "admin"), null)));

    AccessRuleCheck.forMainPort(properties, SCOPES);
    AccessRuleCheck.forMainPort(new OpenTmfSecurityProperties(), SCOPES);

    assertThat(appender.list).isEmpty();
  }

  @Test
  void aSectionThatUsesScopesOrAll_saysHowItsRulesAreDecided() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setScopesMatch(Match.ALL);
    SecureEndpoint ownRolesMatch = rule("DELETE", "/orders/*", roles("write", "auditor"), null);
    ownRolesMatch.setRolesMatch(Match.ALL);
    properties.setSecureEndpoints(List.of(
        rule("GET", "/orders", roles("read"), null),
        rule("POST", "/orders", roles("write"), "orders.write"),
        ownRolesMatch));

    AccessRuleCheck.forMainPort(properties, SCOPES);

    assertThat(appender.list).hasSize(1);
    assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.INFO);
    assertThat(appender.list.get(0).getFormattedMessage()).isEqualTo(
        "Access rules of the main port: roles-match 'any' and scopes-match 'all' by default;"
            + " rules naming scopes: 1 of 3, rules with their own roles-match: 1, with their"
            + " own scopes-match: 0.");
  }

  @Test
  void theManagementSection_hasItsOwnLine() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.getManagement().setRolesMatch(Match.ALL);
    properties.getManagement().setSecureEndpoints(
        List.of(rule("GET", "/actuator/metrics", roles("ops", "admin"), null)));

    AccessRuleCheck.forManagementPort(properties.getManagement(), SCOPES);

    assertThat(appender.list).hasSize(1);
    assertThat(appender.list.get(0).getFormattedMessage())
        .startsWith("Access rules of the management port: roles-match 'all' and scopes-match"
            + " 'any' by default; rules naming scopes: 0 of 1,");
  }

  // ------------------------------------------------------------------ the denial line

  @Test
  void aDenial_isExplainedAtDebug_fromConfigurationOnly() {
    checkLogger.setLevel(Level.DEBUG);
    AccessRuleCheck check =
        mainPortCheck(rule("POST", "/orders/{id}", roles("write"), "orders.write"));
    appender.list.clear();

    check.grants(caller(List.of("secret-role"), "secret.scope"));

    assertThat(appender.list).hasSize(1);
    assertThat(appender.list.get(0).getLevel()).isEqualTo(Level.DEBUG);
    assertThat(appender.list.get(0).getFormattedMessage())
        .isEqualTo("Access denied by the rule POST /orders/{id}, which requires any of roles"
            + " [write] and any of scopes [orders.write]; the caller's token is from issuer"
            + " 'keycloak'.")
        .doesNotContain("secret");
  }

  @Test
  void aGrant_isNotLogged() {
    checkLogger.setLevel(Level.DEBUG);
    AccessRuleCheck check = mainPortCheck(rule("GET", "/orders", null, "orders.read"));
    appender.list.clear();

    assertThat(check.grants(caller(List.of(), "orders.read"))).isTrue();

    assertThat(appender.list).isEmpty();
  }

  @Test
  void withDebugOff_aDenialLogsNothing() {
    checkLogger.setLevel(Level.INFO);
    AccessRuleCheck check = mainPortCheck(rule("GET", "/orders", null, "orders.read"));
    appender.list.clear();

    assertThat(check.grants(caller(List.of(), "other"))).isFalse();

    assertThat(appender.list).isEmpty();
  }

  private static AccessRuleCheck mainPortCheck(SecureEndpoint rule) {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setSecureEndpoints(List.of(rule));
    return AccessRuleCheck.forMainPort(properties, SCOPES).get(0);
  }

  private static Authentication caller(List<String> roles, String scope) {
    Jwt.Builder jwt = Jwt.withTokenValue("test-token")
        .header("alg", "RS256")
        .claim("sub", "test-subject")
        .claim("iss", KEYCLOAK)
        .issuedAt(FIXED_NOW)
        .expiresAt(FIXED_NOW.plusSeconds(3600));
    if (scope != null) {
      jwt.claims(claims -> claims.putAll(Map.of("scope", scope)));
    }
    return new JwtAuthenticationToken(
        jwt.build(), AuthorityUtils.createAuthorityList(roles.toArray(String[]::new)), "user");
  }

  private static SecureEndpoint rule(String method, String path, String[] roles,
      String... scopes) {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setMethod(EndpointMethod.valueOf(method));
    rule.setPath(path);
    rule.setRoles(roles);
    rule.setScopes(scopes == null ? List.of() : List.of(scopes));
    return rule;
  }

  private static String[] roles(String... roles) {
    return roles;
  }
}
