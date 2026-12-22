package org.opentmf.security.model;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * Checks one {@link SecureEndpoint}; see {@link ValidAccessRule}. Nothing here can refuse a rule
 * that was valid before scopes existed: a rule with roles and none of the newer attributes passes
 * every check.
 */
public class AccessRuleValidator implements ConstraintValidator<ValidAccessRule, SecureEndpoint> {

  @Override
  public boolean isValid(SecureEndpoint rule, ConstraintValidatorContext context) {
    if (rule == null) {
      return true;
    }
    Report report = new Report(rule, context);
    if (!rule.namesRoles() && !rule.namesScopes()) {
      report.reject("roles", "an access rule must name roles, scopes or both.");
    }
    if (rule.getRolesMatch() != null && !rule.namesRoles()) {
      report.reject("rolesMatch", "roles-match is set, and the rule names no roles for it to"
          + " apply to. Name the roles or remove the setting.");
    }
    if (rule.getScopesMatch() != null && !rule.namesScopes()) {
      report.reject("scopesMatch", "scopes-match is set, and the rule names no scopes for it to"
          + " apply to. Name the scopes or remove the setting.");
    }
    if (rule.namesScopes()) {
      checkScopes(rule, report);
    }
    return report.isClean();
  }

  private static void checkScopes(SecureEndpoint rule, Report report) {
    for (String scope : rule.getScopes()) {
      if (scope == null || scope.isBlank()) {
        report.reject("scopes", "a scope is blank. Remove the empty entry.");
      } else if (scope.chars().anyMatch(Character::isWhitespace)) {
        report.reject("scopes", "scope '" + scope + "' contains whitespace. A scope is a single"
            + " token (RFC 6749 section 3.3): list each scope as its own entry.");
      }
    }
  }

  /** Collects the failures of one rule, each on its own property and naming the rule. */
  private static final class Report {

    private final String ruleName;
    private final ConstraintValidatorContext context;
    private boolean clean = true;

    Report(SecureEndpoint rule, ConstraintValidatorContext context) {
      this.ruleName = (rule.getMethod() == null ? "" : rule.getMethod() + " ") + rule.getPath();
      this.context = context;
    }

    void reject(String property, String reason) {
      if (clean) {
        context.disableDefaultConstraintViolation();
        clean = false;
      }
      context.buildConstraintViolationWithTemplate(literal(ruleName + ": " + reason))
          .addPropertyNode(property)
          .addConstraintViolation();
    }

    boolean isClean() {
      return clean;
    }

    /**
     * A message template that is its own text: a path pattern is full of braces, and none of
     * them, nor a {@code $}, may be read as a message parameter or an expression.
     */
    private static String literal(String text) {
      StringBuilder escaped = new StringBuilder(text.length() + 8);
      for (int i = 0; i < text.length(); i++) {
        char c = text.charAt(i);
        if (c == '\\' || c == '{' || c == '}' || c == '$') {
          escaped.append('\\');
        }
        escaped.append(c);
      }
      return escaped.toString();
    }
  }
}
