package org.opentmf.security.model;

import java.util.ArrayList;
import java.util.List;
import lombok.Getter;
import lombok.Setter;

/**
 * A secure endpoint consists of a Http Method, a path and what a caller needs to be let through:
 * roles, scopes, or both. A rule must name at least one of the two.
 *
 * <p>What a rule names is required. With only {@link #getRoles() roles} the caller needs the
 * roles; with only {@link #getScopes() scopes} the token needs the scopes; with both, the roles
 * <strong>and</strong> the scopes. Inside each list, {@link Match#ANY} (the built-in default)
 * asks for one entry and {@link Match#ALL} for every entry.
 *
 * @author Gokhan Demir
 */
@Getter
@Setter
@ValidAccessRule
public class SecureEndpoint extends Endpoint {

  /**
   * The roles the rule demands, compared exactly and case-sensitively with the authorities read
   * from the token's {@code authorities-claim}. May be left out when {@link #getScopes()} is set.
   */
  private String[] roles = new String[0];

  /**
   * Whether the caller needs {@code any} one of {@link #getRoles()} or {@code all} of them.
   * Unset, the rule takes its section's {@code roles-match}.
   */
  private Match rolesMatch;

  /**
   * The scopes the rule demands, compared exactly and case-sensitively with the scopes read from
   * the token's {@code scope-claim}. A token whose issuer has no {@code scope-claim}, or that
   * carries no such claim, has no scopes and is refused by a rule that names any.
   */
  private List<String> scopes = new ArrayList<>();

  /**
   * Whether the token needs {@code any} one of {@link #getScopes()} or {@code all} of them.
   * Unset, the rule takes its section's {@code scopes-match}.
   */
  private Match scopesMatch;

  /** Whether the rule names at least one role. */
  public boolean namesRoles() {
    return roles != null && roles.length > 0;
  }

  /** Whether the rule names at least one scope. */
  public boolean namesScopes() {
    return scopes != null && !scopes.isEmpty();
  }
}
