package org.opentmf.security.config;

import java.util.List;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AuthorizeHttpRequestsConfigurer;

/**
 * Registers a section's {@code secure-endpoints} on a servlet chain; shared by the main-port and
 * the management-port configuration so the two cannot drift apart.
 *
 * <p>A rule of earlier releases, roles only and any one of them, is registered with the very
 * call it always was, {@code hasAnyAuthority}. Only a rule that names scopes or asks for all of
 * its roles goes through {@link AccessRuleCheck}.
 */
public final class ServletAccessRules {

  private ServletAccessRules() {
    // Utility class.
  }

  /**
   * Registers the rules, in order, for every HTTP method each of them covers.
   *
   * @param requests the chain's authorization registry
   * @param checks the section's rules, from {@link AccessRuleCheck#forMainPort} or
   *     {@link AccessRuleCheck#forManagementPort}
   */
  public static void register(
      AuthorizeHttpRequestsConfigurer<HttpSecurity>.AuthorizationManagerRequestMatcherRegistry
          requests,
      List<AccessRuleCheck> checks) {
    for (AccessRuleCheck check : checks) {
      for (HttpMethod method : EndpointRules.httpMethodsFor(check.endpoint())) {
        var matched = requests.requestMatchers(method, check.endpoint().getPath());
        if (check.requirement().isAnyRoleOnly()) {
          matched.hasAnyAuthority(check.endpoint().getRoles());
        } else {
          matched.access((authentication, context) ->
              new AuthorizationDecision(check.grants(authentication.get())));
        }
      }
    }
  }
}
