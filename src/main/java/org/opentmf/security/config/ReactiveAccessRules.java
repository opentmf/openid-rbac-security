package org.opentmf.security.config;

import java.util.List;
import org.opentmf.security.metrics.ReactiveRefusals;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorityReactiveAuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.config.web.server.ServerHttpSecurity.AuthorizeExchangeSpec;
import reactor.core.publisher.Mono;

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
          // The very manager hasAnyAuthority(..) installs.
          matched.access(ReactiveRefusals.notingTheReason(
              AuthorityReactiveAuthorizationManager.hasAnyAuthority(check.endpoint().getRoles())));
        } else {
          // No authentication at all is a denial, as it is for Spring's own authority check.
          matched.access(ReactiveRefusals.notingTheReason((authentication, context) ->
              authentication
                  .map(check::decide)
                  .switchIfEmpty(Mono.fromSupplier(() -> check.decide(null)))
                  .cast(AuthorizationResult.class)));
        }
      }
    }
  }
}
