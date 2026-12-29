package org.opentmf.security.config;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;
import org.opentmf.security.model.Match;

/**
 * What one access rule requires of a caller, with both match settings already resolved against
 * the rule's section. Stack-neutral: servlet and reactive decide a request with the same
 * {@link #grants}, so the two cannot drift apart.
 *
 * <p>What a rule names is required: its roles, its scopes, or both. Roles are looked up in the
 * caller's authorities and scopes in the token's scopes; the two are never one set, so a scope
 * cannot satisfy a role of the same name, nor a role a scope. Every comparison is exact and
 * case-sensitive, and a list is a set: an entry named twice asks for nothing more.
 *
 * @param roles the roles the rule names; empty when it names none
 * @param rolesMatch whether one of {@code roles} is enough or all are required
 * @param scopes the scopes the rule names; empty when it names none
 * @param scopesMatch whether one of {@code scopes} is enough or all are required
 */
public record AccessRequirement(
    Set<String> roles, Match rolesMatch, Set<String> scopes, Match scopesMatch) {

  /** Copies both lists, so that the requirement cannot change after the chain is built. */
  public AccessRequirement {
    roles = Collections.unmodifiableSet(new LinkedHashSet<>(roles));
    scopes = Collections.unmodifiableSet(new LinkedHashSet<>(scopes));
  }

  /**
   * Builds a requirement from the lists as configured, in their order and without their
   * repetitions.
   */
  public static AccessRequirement of(Collection<String> roles, Match rolesMatch,
      Collection<String> scopes, Match scopesMatch) {
    return new AccessRequirement(
        new LinkedHashSet<>(roles), rolesMatch, new LinkedHashSet<>(scopes), scopesMatch);
  }

  /**
   * Decides the rule for one caller.
   *
   * @param authorities the caller's authorities, which are the roles read from the token
   * @param tokenScopes the scopes read from the token
   * @return whether the caller holds what the rule names
   */
  public boolean grants(Collection<String> authorities, Set<String> tokenScopes) {
    return grantsRoles(authorities) && grantsScopes(tokenScopes);
  }

  /** Whether the caller holds the roles the rule names; true when it names none. */
  boolean grantsRoles(Collection<String> authorities) {
    return holds(roles, rolesMatch, authorities);
  }

  /** Whether the token carries the scopes the rule names; true when it names none. */
  boolean grantsScopes(Set<String> tokenScopes) {
    return holds(scopes, scopesMatch, tokenScopes);
  }

  private static boolean holds(Set<String> required, Match match, Collection<String> held) {
    if (required.isEmpty()) {
      return true;
    }
    return match == Match.ALL
        ? held.containsAll(required)
        : required.stream().anyMatch(held::contains);
  }

  /** Whether the token's scopes are needed to decide this rule. */
  public boolean namesScopes() {
    return !scopes.isEmpty();
  }

  /**
   * Whether this is a rule as every release before 3.4.0 knew it: roles only, any one of them.
   * Such a rule is registered exactly as it always was.
   */
  public boolean isAnyRoleOnly() {
    return scopes.isEmpty() && !roles.isEmpty() && rolesMatch != Match.ALL;
  }

  /**
   * What the rule requires, for a log line. Configuration values only; nothing of a token.
   */
  public String describe() {
    StringBuilder description = new StringBuilder();
    if (!roles.isEmpty()) {
      description.append(word(rolesMatch)).append(" of roles ").append(roles);
    }
    if (!scopes.isEmpty()) {
      if (!description.isEmpty()) {
        description.append(" and ");
      }
      description.append(word(scopesMatch)).append(" of scopes ").append(scopes);
    }
    return description.toString();
  }

  private static String word(Match match) {
    return match == Match.ALL ? "all" : "any";
  }
}
