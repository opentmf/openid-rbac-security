package org.opentmf.security;

import com.nimbusds.jwt.JWTClaimsSet;
import java.util.Date;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;
import org.opentmf.security.util.TestIssuer;
import org.springframework.test.context.DynamicPropertyRegistry;

/**
 * Scope support as a table, shared by both stacks and both ports, so that servlet and reactive
 * are held to the same answers cell by cell.
 *
 * <p>Four issuers are trusted, each with the token shape of a real provider:
 *
 * <ul>
 *   <li>{@link Issuer#KEYCLOAK}: roles in {@code groups}, scopes in {@code scope}, a
 *       space-delimited string;</li>
 *   <li>{@link Issuer#ENTRA}: roles in {@code roles}, scopes in {@code scp}. A user's token
 *       carries {@code scp} as a string; an application's own token carries no {@code scp} at
 *       all; another provider sends {@code scp} as an array;</li>
 *   <li>{@link Issuer#NESTED}: scopes in the nested claim {@code authz.scope};</li>
 *   <li>{@link Issuer#SILENT}: no scope claim configured, so its tokens have no scopes whatever
 *       they carry.</li>
 * </ul>
 *
 * <p>The main port keeps the built-in defaults ({@code any} for both lists) and overrides them
 * on single rules; the management port turns both defaults to {@code all} and overrides them
 * back on single rules. Every path answers {@code 200} once the rules let the request through.
 */
final class ScopeCells {

  /**
   * What every denial must say, and all it may say: Spring Security's own challenge for a
   * token that lacks privileges, with no word about which scope or role was missing.
   */
  static final String GENERIC_DENIAL = "Bearer error=\"insufficient_scope\","
      + " error_description=\"The request requires higher privileges than provided by the"
      + " access token.\", error_uri=\"https://tools.ietf.org/html/rfc6750#section-3.1\"";

  /** The providers whose token shapes the table uses. */
  enum Issuer { KEYCLOAK, ENTRA, NESTED, SILENT }

  /** Who is asking: no one, or a token of one issuer with the claims under test. */
  record Caller(String label, Issuer issuer, Consumer<JWTClaimsSet.Builder> claims) {

    /** The bearer token, or {@code null} for an anonymous caller. */
    String token(Map<Issuer, TestIssuer> issuers) {
      return issuer == null ? null : issuers.get(issuer).mint(claims);
    }
  }

  record Cell(String method, String path, Caller caller, int status) {

    @Override
    public String toString() {
      return method + " " + path + " as " + caller.label() + " -> " + status;
    }
  }

  private ScopeCells() {
    // Table.
  }

  /** One issuer of each kind for a test class, named so that classes never share a key file. */
  static Map<Issuer, TestIssuer> issuers(String prefix) {
    Map<Issuer, TestIssuer> issuers = new EnumMap<>(Issuer.class);
    for (Issuer issuer : Issuer.values()) {
      String name = prefix + "-" + issuer.name().toLowerCase();
      issuers.put(issuer, TestIssuer.create(name, "https://" + name + ".example.test/main"));
    }
    return issuers;
  }

  /** Trusts the four issuers, each with its own claim names. No top-level scope claim. */
  static void trust(DynamicPropertyRegistry registry, Map<Issuer, TestIssuer> issuers) {
    for (Issuer issuer : Issuer.values()) {
      String entry = "opentmf.security.issuers[" + issuer.ordinal() + "].";
      TestIssuer testIssuer = issuers.get(issuer);
      registry.add(entry + "name", () -> issuer.name().toLowerCase());
      registry.add(entry + "issuer", testIssuer::getIssuer);
      registry.add(entry + "jwk-set-uri", testIssuer::getJwkSetUri);
    }
    registry.add("opentmf.security.authorities-claim", () -> "groups");
    registry.add(claimOf(Issuer.KEYCLOAK, "scope-claim"), () -> "scope");
    registry.add(claimOf(Issuer.ENTRA, "authorities-claim"), () -> "roles");
    registry.add(claimOf(Issuer.ENTRA, "scope-claim"), () -> "scp");
    registry.add(claimOf(Issuer.NESTED, "scope-claim"), () -> "authz.scope");
  }

  private static String claimOf(Issuer issuer, String property) {
    return "opentmf.security.issuers[" + issuer.ordinal() + "]." + property;
  }

  // ------------------------------------------------------------------ main port

  /** The main-port rules: the built-in defaults, with {@code all} set on single rules. */
  static void mainPortRules(DynamicPropertyRegistry registry) {
    String rules = "opentmf.security.secure-endpoints";
    rule(registry, rules, 0, "GET", "/scoped/a", null, "scope.a");
    rule(registry, rules, 1, "GET", "/scoped/b", null, "scope.b");
    rule(registry, rules, 2, "POST", "/scoped/both", "write, admin", "orders.write");
    rule(registry, rules, 3, "DELETE", "/scoped/all-roles", "write, auditor", null);
    registry.add(rules + "[3].roles-match", () -> "all");
    rule(registry, rules, 4, "DELETE", "/scoped/all-scopes", null, "orders.write, orders.delete");
    registry.add(rules + "[4].scopes-match", () -> "all");
    rule(registry, rules, 5, "GET", "/scoped/role-only", "read, admin", null);
    rule(registry, rules, 6, "GET", "/scoped/any-scopes", null, "x, y");
    rule(registry, rules, 7, "DELETE", "/scoped/all-both", "write, auditor",
        "orders.write, orders.delete, orders.write");
    registry.add(rules + "[7].roles-match", () -> "ALL");
    registry.add(rules + "[7].scopes-match", () -> "ALL");
    rule(registry, rules, 8, "GET", "/scoped/authorities", "read", "scope.a");
  }

  static Stream<Cell> mainPort() {
    return Stream.of(
        // ---- the model: endpoint A wants scope A, endpoint B wants scope B
        cell("GET", "/scoped/a", keycloak(List.of(), "scope.a"), 200),
        cell("GET", "/scoped/a", keycloak(List.of(), "scope.b"), 403),
        cell("GET", "/scoped/b", keycloak(List.of(), "scope.b"), 200),
        cell("GET", "/scoped/b", keycloak(List.of(), "scope.a"), 403),
        cell("GET", "/scoped/a", keycloak(List.of(), "openid scope.b scope.a"), 200),
        cell("GET", "/scoped/a", keycloak(List.of("read"), null), 403),
        // ---- exact and case-sensitive
        cell("GET", "/scoped/a", keycloak(List.of(), "Scope.A"), 403),
        cell("GET", "/scoped/a", keycloak(List.of(), "scope.a.b"), 403),
        // ---- a role never stands in for a scope of the same name, nor a scope for a role
        cell("GET", "/scoped/a", keycloak(List.of("scope.a"), null), 403),
        cell("GET", "/scoped/role-only", keycloak(List.of(), "read admin"), 403),
        // ---- a rule with both lists needs both
        cell("POST", "/scoped/both", keycloak(List.of("write"), "orders.write"), 200),
        cell("POST", "/scoped/both", keycloak(List.of("admin"), "orders.write"), 200),
        cell("POST", "/scoped/both", keycloak(List.of("write"), "orders.read"), 403),
        cell("POST", "/scoped/both", keycloak(List.of("write"), null), 403),
        cell("POST", "/scoped/both", keycloak(List.of("read"), "orders.write"), 403),
        cell("POST", "/scoped/both", keycloak(List.of(), null), 403),
        // ---- roles-match all on a rule that has no scopes
        cell("DELETE", "/scoped/all-roles", keycloak(List.of("write", "auditor"), null), 200),
        cell("DELETE", "/scoped/all-roles", keycloak(List.of("write"), null), 403),
        cell("DELETE", "/scoped/all-roles", keycloak(List.of("auditor"), "write"), 403),
        // ---- scopes-match all
        cell("DELETE", "/scoped/all-scopes",
            keycloak(List.of(), "orders.delete orders.write"), 200),
        cell("DELETE", "/scoped/all-scopes", keycloak(List.of(), "orders.write"), 403),
        // ---- scopes under the built-in any
        cell("GET", "/scoped/any-scopes", keycloak(List.of(), "x"), 200),
        cell("GET", "/scoped/any-scopes", keycloak(List.of(), "y"), 200),
        cell("GET", "/scoped/any-scopes", keycloak(List.of(), "z"), 403),
        // ---- both lists under all; a scope the rule names twice is still one scope
        cell("DELETE", "/scoped/all-both",
            keycloak(List.of("write", "auditor"), "orders.write orders.delete"), 200),
        cell("DELETE", "/scoped/all-both",
            keycloak(List.of("write"), "orders.write orders.delete"), 403),
        cell("DELETE", "/scoped/all-both",
            keycloak(List.of("write", "auditor"), "orders.write"), 403),
        // ---- a rule of earlier releases answers the same, with or without scopes in the token
        cell("GET", "/scoped/role-only", keycloak(List.of("read"), null), 200),
        cell("GET", "/scoped/role-only", keycloak(List.of("read"), "scope.a"), 200),
        cell("GET", "/scoped/role-only", keycloak(List.of("admin"), null), 200),
        cell("GET", "/scoped/role-only", keycloak(List.of("other"), null), 403),
        cell("GET", "/scoped/role-only", silent(List.of("read"), null), 200),
        // ---- a GET rule with scopes covers HEAD with the same scopes
        cell("HEAD", "/scoped/a", keycloak(List.of(), "scope.a"), 200),
        cell("HEAD", "/scoped/a", keycloak(List.of(), "scope.b"), 403),
        // ---- no token, or an expired one: 401 before any rule is looked at
        cell("GET", "/scoped/a", ANONYMOUS, 401),
        cell("POST", "/scoped/both", ANONYMOUS, 401),
        cell("DELETE", "/scoped/all-roles", ANONYMOUS, 401),
        cell("HEAD", "/scoped/a", ANONYMOUS, 401),
        cell("GET", "/scoped/a", EXPIRED, 401),
        // ---- token shapes: scp as a string, scp as an array, a nested claim
        cell("GET", "/scoped/a", entraUser(List.of(), "scope.a"), 200),
        cell("GET", "/scoped/a", entraUser(List.of(), "scope.b"), 403),
        cell("GET", "/scoped/a", arrayScp(List.of("other", "scope.a")), 200),
        cell("GET", "/scoped/a", arrayScp(List.of("scope.a scope.b")), 403),
        cell("GET", "/scoped/a", nested("scope.b scope.a"), 200),
        cell("GET", "/scoped/a", nested("scope.b"), 403),
        cell("POST", "/scoped/both", entraUser(List.of("write"), "orders.write"), 200),
        // ---- an application's own Entra token: roles, and no scp at all
        cell("GET", "/scoped/a", entraApplication(List.of("scope.a")), 403),
        cell("POST", "/scoped/both", entraApplication(List.of("write")), 403),
        cell("GET", "/scoped/role-only", entraApplication(List.of("read")), 200),
        cell("DELETE", "/scoped/all-roles", entraApplication(List.of("auditor", "write")), 200),
        // ---- one rule, three issuers: each token is read by its own issuer's claim
        cell("GET", "/scoped/a", silent(List.of(), "scope.a"), 403),
        cell("GET", "/scoped/a", wrongClaim("scp", "scope.a"), 403));
  }

  // ------------------------------------------------------------------ management port

  /**
   * The management-port rules: both defaults turned to {@code all}, and turned back to
   * {@code any} on single rules.
   */
  static void managementPortRules(DynamicPropertyRegistry registry) {
    String section = "opentmf.security.management";
    String rules = section + ".secure-endpoints";
    registry.add(section + ".roles-match", () -> "all");
    registry.add(section + ".scopes-match", () -> "all");
    rule(registry, rules, 0, "GET", "/actuator/metrics", null, "ops.read, ops.audit");
    rule(registry, rules, 1, "GET", "/actuator/env", null, "ops.read, ops.audit");
    registry.add(rules + "[1].scopes-match", () -> "any");
    rule(registry, rules, 2, "GET", "/actuator/beans", "ops, admin", null);
    rule(registry, rules, 3, "GET", "/actuator/conditions", "ops, admin", null);
    registry.add(rules + "[3].roles-match", () -> "any");
    rule(registry, rules, 4, "GET", "/actuator/loggers", "ops", "ops.read");
  }

  static Stream<Cell> managementPort() {
    return Stream.of(
        // ---- scopes inherit the section's all
        cell("GET", "/actuator/metrics", keycloak(List.of(), "ops.read ops.audit"), 200),
        cell("GET", "/actuator/metrics", keycloak(List.of(), "ops.read"), 403),
        cell("GET", "/actuator/metrics", keycloak(List.of("ops", "admin"), null), 403),
        cell("HEAD", "/actuator/metrics", keycloak(List.of(), "ops.audit ops.read"), 200),
        cell("HEAD", "/actuator/metrics", keycloak(List.of(), "ops.audit"), 403),
        // ---- one rule turns its scopes back to any
        cell("GET", "/actuator/env", keycloak(List.of(), "ops.audit"), 200),
        cell("GET", "/actuator/env", keycloak(List.of(), "other"), 403),
        // ---- roles inherit the section's all
        cell("GET", "/actuator/beans", keycloak(List.of("ops", "admin"), null), 200),
        cell("GET", "/actuator/beans", keycloak(List.of("ops"), null), 403),
        // ---- one rule turns its roles back to any: the rule of earlier releases
        cell("GET", "/actuator/conditions", keycloak(List.of("admin"), null), 200),
        cell("GET", "/actuator/conditions", keycloak(List.of("other"), null), 403),
        // ---- both lists
        cell("GET", "/actuator/loggers", keycloak(List.of("ops"), "ops.read"), 200),
        cell("GET", "/actuator/loggers", keycloak(List.of("ops"), null), 403),
        cell("GET", "/actuator/loggers", keycloak(List.of(), "ops.read"), 403),
        // ---- the other issuers, by their own claims
        cell("GET", "/actuator/env", entraUser(List.of(), "ops.read"), 200),
        cell("GET", "/actuator/env", entraApplication(List.of("ops.read")), 403),
        cell("GET", "/actuator/env", silent(List.of(), "ops.read"), 403),
        cell("GET", "/actuator/beans", entraApplication(List.of("admin", "ops")), 200),
        // ---- no token
        cell("GET", "/actuator/metrics", ANONYMOUS, 401),
        cell("GET", "/actuator/beans", ANONYMOUS, 401),
        cell("GET", "/actuator/metrics", EXPIRED, 401),
        // ---- and what the port serves without a rule stays as it was
        cell("GET", "/actuator/health", ANONYMOUS, 200),
        cell("GET", "/actuator/info", ANONYMOUS, 200));
  }

  /**
   * A caller with one role and several scopes, for the endpoint that returns the authorities the
   * application sees: they must be the role and nothing else.
   */
  static final Caller ONE_ROLE_AND_SCOPES = keycloak(List.of("read"), "scope.a scope.b openid");

  // ------------------------------------------------------------------ callers

  static final Caller ANONYMOUS = new Caller("nobody", null, null);

  static final Caller EXPIRED = new Caller("an expired token with scope.a", Issuer.KEYCLOAK,
      claims -> claims
          .claim("scope", "scope.a ops.read ops.audit")
          .expirationTime(Date.from(TestIssuer.now().minusSeconds(60))));

  /** Roles in {@code groups}, scopes in a space-delimited {@code scope}. */
  private static Caller keycloak(List<String> roles, String scope) {
    return new Caller("keycloak" + roles + " scope=" + scope, Issuer.KEYCLOAK, claims -> {
      claims.claim("groups", roles);
      if (scope != null) {
        claims.claim("scope", scope);
      }
    });
  }

  /** A signed-in user's token: roles in {@code roles}, scopes in a string {@code scp}. */
  private static Caller entraUser(List<String> roles, String scp) {
    return new Caller("entra-user" + roles + " scp=" + scp, Issuer.ENTRA,
        claims -> claims.claim("roles", roles).claim("scp", scp));
  }

  /** An application's own token: its application permissions in {@code roles}, no scopes. */
  private static Caller entraApplication(List<String> roles) {
    return new Caller("entra-application" + roles, Issuer.ENTRA,
        claims -> claims.claim("roles", roles));
  }

  /** {@code scp} as an array, one scope per element. */
  private static Caller arrayScp(List<String> scp) {
    return new Caller("array-scp" + scp, Issuer.ENTRA, claims -> claims.claim("scp", scp));
  }

  /** Scopes under a nested claim. */
  private static Caller nested(String scope) {
    return new Caller("nested scope=" + scope, Issuer.NESTED,
        claims -> claims.claim("authz", Map.of("scope", scope)));
  }

  /** A token of the issuer that has no scope claim; whatever it carries is not read. */
  private static Caller silent(List<String> roles, String scope) {
    return new Caller("silent" + roles + " scope=" + scope, Issuer.SILENT, claims -> {
      claims.claim("groups", roles);
      if (scope != null) {
        claims.claim("scope", scope);
      }
    });
  }

  /** A token that carries the scope under another issuer's claim name. */
  private static Caller wrongClaim(String claim, String scope) {
    return new Caller("keycloak with " + claim + "=" + scope, Issuer.KEYCLOAK,
        claims -> claims.claim(claim, scope));
  }

  private static Cell cell(String method, String path, Caller caller, int status) {
    return new Cell(method, path, caller, status);
  }

  private static void rule(DynamicPropertyRegistry registry, String list, int index,
      String method, String path, String roles, String scopes) {
    String entry = list + "[" + index + "].";
    registry.add(entry + "method", () -> method);
    registry.add(entry + "path", () -> path);
    if (roles != null) {
      registry.add(entry + "roles", () -> roles);
    }
    if (scopes != null) {
      registry.add(entry + "scopes", () -> scopes);
    }
  }
}
