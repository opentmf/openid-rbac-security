package org.opentmf.security.config;

import java.util.List;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.config.web.server.ServerHttpSecurity.AuthorizeExchangeSpec;

/**
 * Reactive twin of {@link ServletAccessRules}: registers a section's {@code secure-endpoints} on
 * a reactive chain, for the main port and the management port alike, asking the same
 * {@link AccessRuleCheck} the servlet stack asks.
 */
public final class ReactiveAccessRules {

  private ReactiveAccessRules() {
    // Utility class.
  }

  /**
   * Registers the rules, in order, for every HTTP method each of them covers.
   *
   * @param exchanges the chain's authorization spec
   * @param checks the section's rules, from {@link AccessRuleCheck#forMainPort} or
   *     {@link AccessRuleCheck#forManagementPort}
   */
  public static void register(AuthorizeExchangeSpec exchanges, List<AccessRuleCheck> checks) {
    for (AccessRuleCheck check : checks) {
      for (HttpMethod method : EndpointRules.httpMethodsFor(check.endpoint())) {
        var matched = exchanges.pathMatchers(method, check.endpoint().getPath());
        if (check.requirement().isAnyRoleOnly()) {
          matched.hasAnyAuthority(check.endpoint().getRoles());
        } else {
          // No authentication at all is a denial, as it is for Spring's own authority check.
          matched.access((authentication, context) -> authentication
              .map(check::grants)
              .defaultIfEmpty(false)
              .<AuthorizationResult>map(AuthorizationDecision::new));
        }
      }
    }
  }
}
