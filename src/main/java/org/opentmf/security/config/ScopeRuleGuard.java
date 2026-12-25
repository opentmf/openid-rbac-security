package org.opentmf.security.config;

import java.util.List;
import lombok.RequiredArgsConstructor;
import org.opentmf.security.model.OpenTmfSecurityProperties;
import org.opentmf.security.model.SecureEndpoint;
import org.springframework.beans.factory.InitializingBean;

/**
 * Fails startup when an access rule names {@code scopes} and no trusted issuer has a
 * {@code scope-claim}.
 *
 * <p>Such a rule would refuse every token there is: the library reads scopes only from a claim
 * the deployer named, so with no claim named anywhere no token has any. Whatever is declared
 * must be in effect, and a rule that cannot be satisfied is a mistake to stop at startup rather
 * than an endpoint left closed in silence. Both sections are checked, the management one whether
 * or not it has a port of its own.
 *
 * <p>Reachable only through the {@code scopes} attribute: a configuration without it starts as
 * it always did.
 */
@RequiredArgsConstructor
public class ScopeRuleGuard implements InitializingBean {

  /** The bound properties, or {@code null} when no other auto-configuration bound them. */
  private final OpenTmfSecurityProperties properties;

  @Override
  public void afterPropertiesSet() {
    if (properties == null
        || TokenScopes.from(CommonConfig.resolveIssuers(properties)).readsAnyScope()) {
      return;
    }
    check(OpenTmfSecurityProperties.PREFIX + ".secure-endpoints",
        properties.getSecureEndpoints());
    check(OpenTmfSecurityProperties.PREFIX + ".management.secure-endpoints",
        properties.getManagement().getSecureEndpoints());
  }

  private static void check(String property, List<SecureEndpoint> rules) {
    for (int i = 0; i < rules.size(); i++) {
      SecureEndpoint rule = rules.get(i);
      if (rule.namesScopes()) {
        throw new IllegalStateException(
            property + "[" + i + "] (" + rule.getMethod() + " " + rule.getPath() + ") names"
                + " scopes, and no trusted issuer has a scope claim: no token could ever satisfy"
                + " the rule. Set " + OpenTmfSecurityProperties.PREFIX + ".scope-claim, or "
                + OpenTmfSecurityProperties.PREFIX + ".issuers[].scope-claim for the issuer"
                + " whose tokens carry the scopes, to the claim that lists them.");
      }
    }
  }
}
