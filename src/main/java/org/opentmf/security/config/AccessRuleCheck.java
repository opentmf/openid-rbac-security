package org.opentmf.security.config;

import java.util.List;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.opentmf.security.metrics.RefusalReason;
import org.opentmf.security.model.Match;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.opentmf.security.model.OpenTmfSecurityProperties.Management;
import org.opentmf.security.model.SecureEndpoint;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

/**
 * One configured access rule, ready to be decided for a caller. Stack-neutral: the servlet and
 * the reactive chain each wrap this in their own authorization-manager type and ask the same
 * question, so the two stacks give the same answer by construction.
 *
 * <p>The caller's roles are its authorities and the token's scopes are read from the token by
 * {@link TokenScopes}; they are never one set.
 */
@Slf4j
public final class AccessRuleCheck {

  private final SecureEndpoint endpoint;
  private final AccessRequirement requirement;
  private final TokenScopes tokenScopes;

  private AccessRuleCheck(SecureEndpoint endpoint, AccessRequirement requirement,
      TokenScopes tokenScopes) {
    this.endpoint = endpoint;
    this.requirement = requirement;
    this.tokenScopes = tokenScopes;
  }

  /**
   * The main-port rules in their configured order, each resolved against the main section's
   * {@code roles-match} and {@code scopes-match}.
   */
  public static List<AccessRuleCheck> forMainPort(
      OpenTmfSecurityProperties properties, TokenScopes tokenScopes) {
    return forSection("main", properties.getSecureEndpoints(), properties.getRolesMatch(),
        properties.getScopesMatch(), tokenScopes);
  }

  /**
   * The management-port rules in their configured order, each resolved against the management
   * section's own {@code roles-match} and {@code scopes-match}.
   */
  public static List<AccessRuleCheck> forManagementPort(
      Management management, TokenScopes tokenScopes) {
    return forSection("management", management.getSecureEndpoints(), management.getRolesMatch(),
        management.getScopesMatch(), tokenScopes);
  }

  private static List<AccessRuleCheck> forSection(String port, List<SecureEndpoint> rules,
      Match rolesMatch, Match scopesMatch, TokenScopes tokenScopes) {
    List<AccessRuleCheck> checks = rules.stream()
        .map(rule -> new AccessRuleCheck(
            rule, EndpointRules.requirementFor(rule, rolesMatch, scopesMatch), tokenScopes))
        .toList();
    if (checks.stream().anyMatch(check -> !check.requirement.isAnyRoleOnly())) {
      log.info("Access rules of the {} port: roles-match '{}' and scopes-match '{}' by default;"
              + " rules naming scopes: {} of {}, rules with their own roles-match: {}, with their"
              + " own scopes-match: {}.",
          port, word(rolesMatch), word(scopesMatch),
          rules.stream().filter(SecureEndpoint::namesScopes).count(), rules.size(),
          rules.stream().filter(rule -> rule.getRolesMatch() != null).count(),
          rules.stream().filter(rule -> rule.getScopesMatch() != null).count());
    }
    return checks;
  }

  private static String word(Match match) {
    return match == Match.ALL ? "all" : "any";
  }

  /** The rule as configured: its method, its path and the roles it names. */
  public SecureEndpoint endpoint() {
    return endpoint;
  }

  /** What the rule requires, with both match settings resolved. */
  public AccessRequirement requirement() {
    return requirement;
  }

  /**
   * Decides the rule for one caller; see {@link #decide}.
   *
   * @param authentication the caller, or {@code null} when there is none
   * @return whether the caller is authenticated and holds what the rule names
   */
  public boolean grants(Authentication authentication) {
    return decide(authentication).isGranted();
  }

  /**
   * Decides the rule for one caller. A denial is explained in the log at {@code DEBUG}, in
   * configuration values only; the response says nothing more than any other {@code 403}. A
   * caller that lacks both the roles and the scopes is denied for its roles.
   *
   * @param authentication the caller, or {@code null} when there is none
   * @return the decision; granted when the caller is authenticated and holds what the rule names
   */
  public AccessRuleDecision decide(Authentication authentication) {
    if (authentication == null || !authentication.isAuthenticated()) {
      return AccessRuleDecision.denied(RefusalReason.DENIED);
    }
    Set<String> scopes =
        requirement.namesScopes() ? tokenScopes.of(authentication) : Set.of();
    boolean holdsRoles = requirement.grantsRoles(
        AuthorityUtils.authorityListToSet(authentication.getAuthorities()));
    if (holdsRoles && requirement.grantsScopes(scopes)) {
      return AccessRuleDecision.GRANTED;
    }
    if (log.isDebugEnabled()) {
      log.debug("Access denied by the rule {} {}, which requires {}; the caller's token is from"
              + " issuer '{}'.",
          endpoint.getMethod(), endpoint.getPath(), requirement.describe(),
          tokenScopes.issuerName(authentication));
    }
    return AccessRuleDecision.denied(
        holdsRoles ? RefusalReason.MISSING_SCOPE : RefusalReason.MISSING_ROLE);
  }
}
