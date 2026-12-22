package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.opentmf.security.model.Match;

/**
 * The truth table of a rule: what it names is required, each list by its own {@code any} or
 * {@code all}, and roles and scopes never stand in for one another.
 */
class AccessRequirementTest {

  // ------------------------------------------------------------------ roles only

  @ParameterizedTest
  @CsvSource({
      "ANY, read, true",
      "ANY, admin, true",
      "ANY, read|admin, true",
      "ANY, other, false",
      "ANY, '', false",
      "ALL, read, false",
      "ALL, admin, false",
      "ALL, read|admin, true",
      "ALL, read|admin|other, true",
      "ALL, '', false"})
  void rolesOnly(Match match, String held, boolean granted) {
    AccessRequirement requirement =
        requirement(List.of("read", "admin"), match, List.of(), Match.ANY);

    assertThat(requirement.grants(list(held), Set.of())).isEqualTo(granted);
    // The token's scopes are irrelevant to a rule that names none.
    assertThat(requirement.grants(list(held), Set.of("read", "admin", "x"))).isEqualTo(granted);
  }

  // ------------------------------------------------------------------ scopes only

  @ParameterizedTest
  @CsvSource({
      "ANY, orders.read, true",
      "ANY, orders.write, true",
      "ANY, orders.read|orders.write, true",
      "ANY, other, false",
      "ANY, '', false",
      "ALL, orders.read, false",
      "ALL, orders.read|orders.write, true",
      "ALL, orders.read|orders.write|other, true",
      "ALL, '', false"})
  void scopesOnly(Match match, String held, boolean granted) {
    AccessRequirement requirement =
        requirement(List.of(), Match.ANY, List.of("orders.read", "orders.write"), match);

    assertThat(requirement.grants(List.of(), set(held))).isEqualTo(granted);
    // The caller's roles are irrelevant to a rule that names none.
    assertThat(requirement.grants(List.of("orders.read", "orders.write"), set(held)))
        .isEqualTo(granted);
  }

  // ------------------------------------------------------------------ both

  @ParameterizedTest
  @CsvSource({
      "write, orders.write, true",
      "admin, orders.write, true",
      "write, other, false",
      "write, '', false",
      "other, orders.write, false",
      "'', orders.write, false",
      "'', '', false"})
  void rolesAndScopes_areBothRequired(String roles, String scopes, boolean granted) {
    AccessRequirement requirement =
        requirement(List.of("write", "admin"), Match.ANY, List.of("orders.write"), Match.ANY);

    assertThat(requirement.grants(list(roles), set(scopes))).isEqualTo(granted);
  }

  @ParameterizedTest
  @CsvSource({
      "write|auditor, orders.write|orders.delete, true",
      "write, orders.write|orders.delete, false",
      "write|auditor, orders.write, false",
      "write, orders.write, false"})
  void rolesAndScopes_eachListByItsOwnMatch(String roles, String scopes, boolean granted) {
    AccessRequirement requirement = requirement(
        List.of("write", "auditor"), Match.ALL,
        List.of("orders.write", "orders.delete"), Match.ALL);

    assertThat(requirement.grants(list(roles), set(scopes))).isEqualTo(granted);
  }

  @Test
  void theTwoListsCanMatchDifferently() {
    AccessRequirement requirement = requirement(
        List.of("write", "admin"), Match.ANY, List.of("a", "b"), Match.ALL);

    assertThat(requirement.grants(List.of("admin"), Set.of("a", "b"))).isTrue();
    assertThat(requirement.grants(List.of("admin"), Set.of("a"))).isFalse();
    assertThat(requirement.grants(List.of(), Set.of("a", "b"))).isFalse();
  }

  // ------------------------------------------------------------------ never interchangeable

  @Test
  void aScopeNeverSatisfiesARole_andARoleNeverSatisfiesAScope() {
    AccessRequirement roleRule = requirement(List.of("admin"), Match.ANY, List.of(), Match.ANY);
    AccessRequirement scopeRule =
        requirement(List.of(), Match.ANY, List.of("orders.write"), Match.ANY);

    assertThat(roleRule.grants(List.of(), Set.of("admin"))).isFalse();
    assertThat(scopeRule.grants(List.of("orders.write"), Set.of())).isFalse();
  }

  @Test
  void matchingIsExactAndCaseSensitive_forRolesAndForScopes() {
    AccessRequirement requirement =
        requirement(List.of("Admin"), Match.ANY, List.of("orders.read"), Match.ANY);

    assertThat(requirement.grants(List.of("Admin"), Set.of("orders.read"))).isTrue();
    assertThat(requirement.grants(List.of("admin"), Set.of("orders.read"))).isFalse();
    assertThat(requirement.grants(List.of("Admin"), Set.of("Orders.Read"))).isFalse();
    assertThat(requirement.grants(List.of("Admin"), Set.of("orders.read.all"))).isFalse();
    assertThat(requirement.grants(List.of("Admin "), Set.of("orders.read"))).isFalse();
  }

  /** A list is a set: naming an entry twice asks for nothing more. */
  @Test
  void aRepeatedEntryChangesNothing_underAnyAndUnderAll() {
    AccessRequirement all = requirement(
        List.of("write", "write"), Match.ALL, List.of("a", "a", "b"), Match.ALL);
    AccessRequirement any = requirement(
        List.of("write", "write"), Match.ANY, List.of("a", "a"), Match.ANY);

    assertThat(all.roles()).containsExactly("write");
    assertThat(all.scopes()).containsExactly("a", "b");
    assertThat(all.grants(List.of("write"), Set.of("a", "b"))).isTrue();
    assertThat(all.grants(List.of("write"), Set.of("a"))).isFalse();
    assertThat(any.grants(List.of("write"), Set.of("a"))).isTrue();
  }

  // ------------------------------------------------------------------ what the wiring asks

  @Test
  void onlyARoleListUnderAny_isTheRuleOfEarlierReleases() {
    assertThat(requirement(List.of("read"), Match.ANY, List.of(), Match.ANY).isAnyRoleOnly())
        .isTrue();
    assertThat(requirement(List.of("read"), Match.ANY, List.of(), Match.ALL).isAnyRoleOnly())
        .as("a scopes-match with no scopes to apply to changes nothing").isTrue();
    assertThat(requirement(List.of("read"), Match.ALL, List.of(), Match.ANY).isAnyRoleOnly())
        .isFalse();
    assertThat(requirement(List.of("read"), Match.ANY, List.of("a"), Match.ANY).isAnyRoleOnly())
        .isFalse();
    assertThat(requirement(List.of(), Match.ANY, List.of("a"), Match.ANY).isAnyRoleOnly())
        .isFalse();
  }

  @Test
  void namesScopes_saysWhetherTheTokensScopesAreNeeded() {
    assertThat(requirement(List.of("read"), Match.ALL, List.of(), Match.ANY).namesScopes())
        .isFalse();
    assertThat(requirement(List.of(), Match.ANY, List.of("a"), Match.ANY).namesScopes()).isTrue();
  }

  @Test
  void describe_saysWhatTheRuleRequires_fromConfigurationOnly() {
    assertThat(requirement(List.of("read", "admin"), Match.ANY, List.of(), Match.ANY).describe())
        .isEqualTo("any of roles [read, admin]");
    assertThat(requirement(List.of(), Match.ANY, List.of("a", "b"), Match.ALL).describe())
        .isEqualTo("all of scopes [a, b]");
    assertThat(requirement(List.of("write"), Match.ALL, List.of("a"), Match.ANY).describe())
        .isEqualTo("all of roles [write] and any of scopes [a]");
  }

  private static AccessRequirement requirement(
      List<String> roles, Match rolesMatch, List<String> scopes, Match scopesMatch) {
    return AccessRequirement.of(roles, rolesMatch, scopes, scopesMatch);
  }

  private static List<String> list(String barSeparated) {
    return barSeparated.isEmpty() ? List.of() : List.of(barSeparated.split("\\|"));
  }

  private static Set<String> set(String barSeparated) {
    return Set.copyOf(list(barSeparated));
  }
}
