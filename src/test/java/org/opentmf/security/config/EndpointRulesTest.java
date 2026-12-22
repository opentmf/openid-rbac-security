package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.EnumSource.Mode;
import org.opentmf.security.model.Endpoint;
import org.opentmf.security.model.EndpointMethod;
import org.opentmf.security.model.Match;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.opentmf.security.model.SecureEndpoint;
import org.springframework.http.HttpMethod;

/**
 * @author Gokhan Demir
 */
class EndpointRulesTest {

  @Test
  void httpMethodsFor_whenGet_alsoCoversHead() {
    assertThat(EndpointRules.httpMethodsFor(endpoint(EndpointMethod.GET)))
        .containsExactly(HttpMethod.GET, HttpMethod.HEAD);
  }

  @ParameterizedTest
  @EnumSource(value = EndpointMethod.class, names = "GET", mode = Mode.EXCLUDE)
  void httpMethodsFor_whenNotGet_coversOnlyThatMethod(EndpointMethod method) {
    assertThat(EndpointRules.httpMethodsFor(endpoint(method)))
        .containsExactly(method.toHttpMethod());
  }

  @Test
  void optionsAllow_whenNothingDeclared_offersEveryMethodButTrace() {
    Set<HttpMethod> allowed = EndpointRules.optionsAllow(Set.of());

    assertThat(allowed)
        .contains(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.OPTIONS)
        .doesNotContain(HttpMethod.TRACE);
  }

  @Test
  void optionsAllow_whenGetDeclared_slotsHeadInRightAfterGet() {
    // Spring's HttpOptionsHandler puts HEAD immediately after GET; matching its answer
    // byte for byte means matching the order too, so DELETE comes after HEAD here.
    assertThat(EndpointRules.optionsAllow(ordered(HttpMethod.GET, HttpMethod.DELETE)))
        .containsExactly(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.DELETE, HttpMethod.OPTIONS);
  }

  @Test
  void optionsAllow_whenGetNotDeclared_doesNotAddHead() {
    assertThat(EndpointRules.optionsAllow(ordered(HttpMethod.POST)))
        .containsExactly(HttpMethod.POST, HttpMethod.OPTIONS);
  }

  @Test
  void optionsAllowHeader_joinsWithABareComma_asSpringsOptionsHandlerDoes() {
    assertThat(EndpointRules.optionsAllowHeader(ordered(HttpMethod.GET, HttpMethod.HEAD)))
        .isEqualTo("GET,HEAD");
  }

  // ------------------------------------------------------------------ the matrix

  @Test
  void answerFor_aPathNoHandlerServes_isNotFound_whateverTheMethod() {
    assertThat(EndpointRules.answerFor(HttpMethod.GET, SupportedMethods.notServed()).kind())
        .isEqualTo(MatrixAnswer.Kind.NOT_FOUND);
    assertThat(EndpointRules.answerFor(HttpMethod.OPTIONS, SupportedMethods.notServed()).kind())
        .isEqualTo(MatrixAnswer.Kind.NOT_FOUND);
    assertThat(EndpointRules.answerFor(HttpMethod.valueOf("BREW"), SupportedMethods.notServed())
        .kind()).isEqualTo(MatrixAnswer.Kind.NOT_FOUND);
  }

  @Test
  void answerFor_aMethodThePathDoesNotImplement_isMethodNotAllowed_unknownNamesIncluded() {
    var served = new SupportedMethods(ordered(HttpMethod.GET, HttpMethod.DELETE), false);

    assertThat(EndpointRules.answerFor(HttpMethod.PUT, served).kind())
        .isEqualTo(MatrixAnswer.Kind.METHOD_NOT_ALLOWED);
    assertThat(EndpointRules.answerFor(HttpMethod.valueOf("PROPFIND"), served).kind())
        .isEqualTo(MatrixAnswer.Kind.METHOD_NOT_ALLOWED);
    assertThat(EndpointRules.answerFor(HttpMethod.PUT, served).allow()).isEmpty();
  }

  @Test
  void answerFor_anImplementedMethod_proceeds() {
    var served = new SupportedMethods(ordered(HttpMethod.GET, HttpMethod.DELETE), false);

    assertThat(EndpointRules.answerFor(HttpMethod.DELETE, served).kind())
        .isEqualTo(MatrixAnswer.Kind.PROCEED);
  }

  /** Spring serves {@code HEAD} from the {@code GET} handler, so the matrix must too. */
  @Test
  void answerFor_headOnAGetPath_proceeds() {
    var served = new SupportedMethods(ordered(HttpMethod.GET), false);

    assertThat(EndpointRules.answerFor(HttpMethod.HEAD, served).kind())
        .isEqualTo(MatrixAnswer.Kind.PROCEED);
  }

  @Test
  void answerFor_aMappingThatNamesNoMethod_proceedsForEveryMethod() {
    var served = new SupportedMethods(Set.of(), true);

    assertThat(EndpointRules.answerFor(HttpMethod.valueOf("BREW"), served).kind())
        .isEqualTo(MatrixAnswer.Kind.PROCEED);
  }

  @Test
  void answerFor_plainOptions_isSpringsOptionsAnswer() {
    var served = new SupportedMethods(ordered(HttpMethod.GET, HttpMethod.POST), false);

    MatrixAnswer answer = EndpointRules.answerFor(HttpMethod.OPTIONS, served);

    assertThat(answer.kind()).isEqualTo(MatrixAnswer.Kind.OPTIONS);
    assertThat(answer.allow())
        .containsExactly(HttpMethod.GET, HttpMethod.HEAD, HttpMethod.POST, HttpMethod.OPTIONS);
  }

  @Test
  void answerFor_optionsTheApplicationMapsItself_proceeds() {
    var served = new SupportedMethods(ordered(HttpMethod.GET, HttpMethod.OPTIONS), false);

    assertThat(EndpointRules.answerFor(HttpMethod.OPTIONS, served).kind())
        .isEqualTo(MatrixAnswer.Kind.PROCEED);
  }

  // ------------------------------------------------------------------ requirementFor

  @Test
  void requirementFor_aRuleOfEarlierReleases_isAnyOfItsRoles() {
    AccessRequirement requirement = EndpointRules.requirementFor(
        rule(new String[] {"read", "admin"}, null, List.of(), null), Match.ANY, Match.ANY);

    assertThat(requirement.roles()).containsExactly("read", "admin");
    assertThat(requirement.rolesMatch()).isEqualTo(Match.ANY);
    assertThat(requirement.scopes()).isEmpty();
    assertThat(requirement.isAnyRoleOnly()).isTrue();
  }

  @Test
  void requirementFor_aRuleInheritsTheSectionDefaults() {
    AccessRequirement requirement = EndpointRules.requirementFor(
        rule(new String[] {"write", "auditor"}, null, List.of("a", "b"), null),
        Match.ALL, Match.ALL);

    assertThat(requirement.rolesMatch()).isEqualTo(Match.ALL);
    assertThat(requirement.scopesMatch()).isEqualTo(Match.ALL);
    assertThat(requirement.isAnyRoleOnly()).isFalse();
  }

  @Test
  void requirementFor_aRulesOwnSettingsOverrideTheSectionDefaults_eachOnItsOwn() {
    AccessRequirement backToAny = EndpointRules.requirementFor(
        rule(new String[] {"read", "admin"}, Match.ANY, List.of("a", "b"), null),
        Match.ALL, Match.ALL);
    AccessRequirement upToAll = EndpointRules.requirementFor(
        rule(new String[] {"read", "admin"}, null, List.of("a", "b"), Match.ALL),
        Match.ANY, Match.ANY);

    assertThat(backToAny.rolesMatch()).isEqualTo(Match.ANY);
    assertThat(backToAny.scopesMatch()).isEqualTo(Match.ALL);
    assertThat(upToAll.rolesMatch()).isEqualTo(Match.ANY);
    assertThat(upToAll.scopesMatch()).isEqualTo(Match.ALL);
  }

  /** The two sections are resolved from their own defaults; neither reads the other's. */
  @Test
  void requirementFor_mainAndManagementSections_resolveIndependently() {
    OpenTmfSecurityProperties properties = new OpenTmfSecurityProperties();
    properties.setRolesMatch(Match.ALL);
    properties.getManagement().setScopesMatch(Match.ALL);
    SecureEndpoint rule = rule(new String[] {"ops", "admin"}, null, List.of("a", "b"), null);

    AccessRequirement main = EndpointRules.requirementFor(rule, properties);
    AccessRequirement management =
        EndpointRules.requirementFor(rule, properties.getManagement());

    assertThat(main.rolesMatch()).isEqualTo(Match.ALL);
    assertThat(main.scopesMatch()).isEqualTo(Match.ANY);
    assertThat(management.rolesMatch()).isEqualTo(Match.ANY);
    assertThat(management.scopesMatch()).isEqualTo(Match.ALL);
  }

  /** An emptied default ({@code roles-match:} with no value) binds to nothing; that is any. */
  @Test
  void requirementFor_aSectionDefaultLeftEmpty_isAny() {
    AccessRequirement requirement = EndpointRules.requirementFor(
        rule(new String[] {"read"}, null, List.of("a"), null), null, null);

    assertThat(requirement.rolesMatch()).isEqualTo(Match.ANY);
    assertThat(requirement.scopesMatch()).isEqualTo(Match.ANY);
  }

  @Test
  void requirementFor_aScopeOnlyRule_hasNoRoles() {
    AccessRequirement requirement = EndpointRules.requirementFor(
        rule(null, null, List.of("orders.import"), null), Match.ANY, Match.ANY);

    assertThat(requirement.roles()).isEmpty();
    assertThat(requirement.scopes()).containsExactly("orders.import");
    assertThat(requirement.isAnyRoleOnly()).isFalse();
  }

  private static SecureEndpoint rule(
      String[] roles, Match rolesMatch, List<String> scopes, Match scopesMatch) {
    SecureEndpoint rule = new SecureEndpoint();
    rule.setMethod(EndpointMethod.GET);
    rule.setPath("/orders");
    rule.setRoles(roles);
    rule.setRolesMatch(rolesMatch);
    rule.setScopes(scopes);
    rule.setScopesMatch(scopesMatch);
    return rule;
  }

  private static Endpoint endpoint(EndpointMethod method) {
    Endpoint endpoint = new Endpoint();
    endpoint.setMethod(method);
    endpoint.setPath("/car");
    return endpoint;
  }

  private static Set<HttpMethod> ordered(HttpMethod... methods) {
    return new LinkedHashSet<>(Arrays.asList(methods));
  }
}
