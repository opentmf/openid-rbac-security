package org.opentmf.security;

import com.nimbusds.jwt.JWTClaimsSet;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Stream;
import org.opentmf.security.util.TestIssuer;
import org.springframework.test.context.DynamicPropertyRegistry;

/**
 * What each request must add to the counters, as a table shared by both stacks: at most one
 * refusal, named by reason and by the configured issuer, and at most one accepted token.
 *
 * <p>Two trust configurations: two named issuers, of which the first accepts one audience only,
 * and the single-issuer mode, where a token's {@code iss} is not looked at.
 */
final class RefusedRequestCells {

  static final String FIRST = "first-login";
  static final String SECOND = "second-login";
  static final String SINGLE = "single-issuer";
  static final String OTHER = "other";

  /** Values a hostile token may carry in {@code iss}; none of them may ever become a label. */
  static final List<String> ODD_ISSUERS = List.of(
      "https://stranger.example.test/" + "x".repeat(2000),
      "a\"b\\c\n{issuer=\"" + FIRST + "\"} \u03a9 \u0000",
      FIRST,
      SINGLE,
      " ");

  /** The trusted issuers and a stranger that signs with a key nobody trusts. */
  record Issuers(TestIssuer first, TestIssuer second, TestIssuer stranger) {

    static Issuers create(String prefix) {
      return new Issuers(
          TestIssuer.create(prefix + "-first", "https://" + prefix + ".example.test/first"),
          TestIssuer.create(prefix + "-second", "https://" + prefix + ".example.test/second"),
          TestIssuer.create(prefix + "-stranger", "https://" + prefix + ".example.test/stranger"));
    }
  }

  /**
   * One request and what it must count.
   *
   * @param reason the refusal's reason, or {@code null} when nothing is refused
   * @param issuer the refusal's issuer label
   * @param accepted the issuer whose token is accepted, or {@code null}
   */
  record Cell(String label, boolean management, String method, String path,
      Function<Issuers, String> authorization, int status,
      String reason, String issuer, String accepted) {

    Cell accepts(String acceptedIssuer) {
      return new Cell(
          label, management, method, path, authorization, status, reason, issuer, acceptedIssuer);
    }

    Cell with(String otherMethod) {
      return new Cell(
          label, management, otherMethod, path, authorization, status, reason, issuer, accepted);
    }

    Cell onTheManagementPort() {
      return new Cell(
          label, true, method, path, authorization, status, reason, issuer, accepted);
    }

    @Override
    public String toString() {
      return method + " " + path + ": " + label + " -> " + status + " " + reason + "/" + issuer
          + ", accepted " + accepted;
    }
  }

  private RefusedRequestCells() {
    // Table.
  }

  static void rules(DynamicPropertyRegistry registry) {
    String prefix = "opentmf.security.";
    registry.add(prefix + "authorities-claim", () -> "groups");
    registry.add(prefix + "scope-claim", () -> "scope");
    rule(registry, prefix, 0, "/scoped/role", "read, write", null);
    rule(registry, prefix, 1, "/scoped/scope", null, "scope.a");
    rule(registry, prefix, 2, "/scoped/both", "read", "scope.a");
    rule(registry, prefix, 3, "/scoped/all-roles", "read, write", null);
    registry.add(prefix + "secure-endpoints[3].roles-match", () -> "all");
    registry.add(prefix + "whitelist[0]", () -> "/scoped/open");
    registry.add(prefix + "blacklist[0]", () -> "/scoped/closed");
    rule(registry, prefix + "management.", 0, "/actuator/metrics", "ops", null);
  }

  static void trustTwo(DynamicPropertyRegistry registry, Issuers issuers) {
    trust(registry, 0, FIRST, issuers.first());
    registry.add("opentmf.security.issuers[0].audiences[0]", () -> "api");
    trust(registry, 1, SECOND, issuers.second());
  }

  static void trustOne(DynamicPropertyRegistry registry, Issuers issuers) {
    registry.add("opentmf.security.jwk-set-uri", () -> issuers.first().getJwkSetUri());
  }

  private static void trust(
      DynamicPropertyRegistry registry, int index, String name, TestIssuer issuer) {
    String entry = "opentmf.security.issuers[" + index + "].";
    registry.add(entry + "name", () -> name);
    registry.add(entry + "issuer", issuer::getIssuer);
    registry.add(entry + "jwk-set-uri", issuer::getJwkSetUri);
  }

  private static void rule(DynamicPropertyRegistry registry, String section, int index,
      String path, String roles, String scopes) {
    String entry = section + "secure-endpoints[" + index + "].";
    registry.add(entry + "method", () -> "GET");
    registry.add(entry + "path", () -> path);
    if (roles != null) {
      registry.add(entry + "roles", () -> roles);
    }
    if (scopes != null) {
      registry.add(entry + "scopes", () -> scopes);
    }
  }

  // ------------------------------------------------------------------ two issuers

  static Stream<Cell> twoIssuers() {
    return Stream.of(
        Stream.of(
            // ---- no login service can be named: the request carries none, or none we trust
            refused("no token", issuers -> null, "no_token", OTHER),
            refused("another scheme", issuers -> "Basic dXNlcjpwYXNz", "no_token", OTHER),
            refused("a malformed header", issuers -> "Bearer not!a!token", "unreadable", OTHER),
            refused("not a token", issuers -> "Bearer abc", "unreadable", OTHER),
            refused("a token without an issuer",
                bearer(issuers -> issuers.first().mintWithIssuer(null, read())),
                "unknown_issuer", OTHER),
            refused("an issuer nobody configured",
                bearer(issuers -> issuers.stranger().mint(read())), "unknown_issuer", OTHER),
            // ---- the token of a configured issuer, faulty in one way
            refused("a key the issuer does not publish",
                bearer(issuers -> issuers.stranger()
                    .mintWithIssuer(issuers.first().getIssuer(), read())),
                "unknown_key", FIRST),
            refused("a signature of another token", bearer(issuers ->
                    forged(issuers.first(), issuers.first().getIssuer())), "bad_signature", FIRST),
            refused("no signature", bearer(issuers -> issuers.first().mintUnsigned()),
                OTHER, FIRST),
            refused("run out", bearer(issuers ->
                issuers.first().mint(read().andThen(endedAt(-120)))), "expired", FIRST),
            refused("not valid yet", bearer(issuers ->
                issuers.first().mint(read().andThen(startsAt(600)))), "not_yet_valid", FIRST),
            refused("another audience", bearer(issuers ->
                    issuers.first().mint(read().andThen(claims -> claims.audience("else")))),
                "wrong_audience", FIRST),
            refused("no audience", bearer(issuers -> issuers.first().mint(
                    read().andThen(claims -> claims.audience((String) null)))),
                "wrong_audience", FIRST),
            refused("another audience, and run out", bearer(issuers -> issuers.first().mint(
                    read().andThen(endedAt(-120)).andThen(claims -> claims.audience("else")))),
                "wrong_audience", FIRST),
            refused("the second issuer's token, run out", bearer(issuers ->
                issuers.second().mint(read().andThen(endedAt(-120)))), "expired", SECOND),
            // ---- a good token, and a rule that refuses it
            denied("no role", "/scoped/role", caller("none", null), "missing_role"),
            denied("one of two roles", "/scoped/all-roles", caller("read", null), "missing_role"),
            denied("no scope", "/scoped/scope", caller("read", "scope.b"), "missing_scope"),
            denied("the role but not the scope", "/scoped/both", caller("read", null),
                "missing_scope"),
            denied("the scope but not the role", "/scoped/both", caller("none", "scope.a"),
                "missing_role"),
            denied("neither", "/scoped/both", caller("none", null), "missing_role"),
            denied("a blacklisted path", "/scoped/closed", caller("read", null), "denied"),
            denied("a path without a rule", "/scoped/unlisted", caller("read", null), "denied"),
            denied("no role", "/scoped/role",
                bearer(issuers -> issuers.second().mint(roles("none"))), "missing_role", SECOND),
            // ---- nothing refused
            passed("a role", "/scoped/role", caller("read", null), 200, FIRST),
            passed("the second issuer", "/scoped/role",
                bearer(issuers -> issuers.second().mint(read())), 200, SECOND),
            passed("a scope", "/scoped/scope", caller("none", "scope.a"), 200, FIRST),
            passed("nobody, whitelisted", "/scoped/open", issuers -> null, 200, null),
            passed("a token, whitelisted", "/scoped/open", caller("none", null), 200, FIRST),
            passed("OPTIONS without a rule", "/scoped/role", caller("none", null), 200, FIRST)
                .with("OPTIONS"),
            passed("no such path", "/nothing/here", issuers -> null, 404, null),
            passed("no such method", "/scoped/role", issuers -> null, 405, null).with("PATCH"),
            // ---- a faulty token is refused on a whitelisted path as well
            new Cell("run out, whitelisted", false, "GET", "/scoped/open",
                bearer(issuers -> issuers.first().mint(read().andThen(endedAt(-120)))),
                401, "expired", FIRST, null),
            // ---- the management port counts into the same series
            new Cell("nobody", true, "GET", "/actuator/metrics", issuers -> null,
                401, "no_token", OTHER, null),
            new Cell("run out", true, "GET", "/actuator/metrics",
                bearer(issuers -> issuers.first().mint(read().andThen(endedAt(-120)))),
                401, "expired", FIRST, null),
            denied("no role", "/actuator/metrics", caller("read", null), "missing_role")
                .onTheManagementPort(),
            passed("a role", "/actuator/metrics", caller("ops", null), 200, FIRST)
                .onTheManagementPort()),
        ODD_ISSUERS.stream().map(odd -> refused("an odd issuer " + shown(odd),
            bearer(issuers -> issuers.stranger().mintWithIssuer(odd, read())),
            "unknown_issuer", OTHER)))
        .flatMap(Function.identity());
  }

  /**
   * A token bound to a DPoP key, sent as a plain bearer token. Spring Security's servlet filter
   * refuses it after the decoder accepted it; the reactive one lets it pass.
   */
  static Cell boundToAKey(int status, String reason) {
    return new Cell("a token bound to a key", false, "GET", "/scoped/role",
        bearer(issuers -> issuers.first().mint(read().andThen(
            claims -> claims.claim("cnf", Map.of("jkt", "thumbprint"))))),
        status, reason, reason == null ? null : OTHER, FIRST);
  }

  // ------------------------------------------------------------------ single-issuer mode

  static Stream<Cell> singleIssuer() {
    return Stream.of(
        Stream.of(
            refused("no token", issuers -> null, "no_token", OTHER),
            refused("a malformed header", issuers -> "Bearer not!a!token", "unreadable", OTHER),
            refused("not a token", issuers -> "Bearer abc", "unreadable", SINGLE),
            refused("a payload that is no JSON", bearer(issuers -> {
              String[] parts = issuers.first().mint(read()).split("\\.");
              return parts[0] + ".bm90LWpzb24." + parts[2];
            }), "unreadable", SINGLE),
            refused("no signature", bearer(issuers -> issuers.first().mintUnsigned()),
                OTHER, SINGLE),
            refused("another type of token",
                bearer(issuers -> issuers.first().mintTyped("other+jwt", read())), OTHER, SINGLE),
            refused("run out", bearer(issuers ->
                issuers.first().mint(read().andThen(endedAt(-120)))), "expired", SINGLE),
            refused("not valid yet", bearer(issuers ->
                issuers.first().mint(read().andThen(startsAt(600)))), "not_yet_valid", SINGLE),
            denied("no role", "/scoped/role",
                bearer(issuers -> issuers.first().mint(roles("none"))), "missing_role", SINGLE),
            denied("a path without a rule", "/scoped/unlisted",
                bearer(issuers -> issuers.first().mint(read())), "denied", SINGLE),
            passed("any issuer, the trusted key", "/scoped/role",
                bearer(issuers -> issuers.first().mintWithIssuer("https://any.test", read())),
                200, SINGLE)),
        // ---- the token's own issuer is not checked here, and never shows
        ODD_ISSUERS.stream().map(odd -> refused("a foreign key and the issuer " + shown(odd),
            bearer(issuers -> issuers.stranger().mintWithIssuer(odd, read())),
            "unknown_key", SINGLE)),
        ODD_ISSUERS.stream().map(odd -> refused("a forged signature and the issuer " + shown(odd),
            bearer(issuers -> forged(issuers.first(), odd)), "bad_signature", SINGLE)))
        .flatMap(Function.identity());
  }

  // ------------------------------------------------------------------ requests

  private static Cell refused(
      String label, Function<Issuers, String> authorization, String reason, String issuer) {
    return new Cell(
        label, false, "GET", "/scoped/role", authorization, 401, reason, issuer, null);
  }

  private static Cell denied(
      String label, String path, Function<Issuers, String> authorization, String reason) {
    return denied(label, path, authorization, reason, FIRST);
  }

  /** A denial: the token was accepted first. */
  private static Cell denied(String label, String path, Function<Issuers, String> authorization,
      String reason, String issuer) {
    return new Cell(label, false, "GET", path, authorization, 403, reason, issuer, issuer);
  }

  private static Cell passed(String label, String path, Function<Issuers, String> authorization,
      int status, String accepted) {
    return new Cell(label, false, "GET", path, authorization, status, null, null, accepted);
  }

  private static Function<Issuers, String> bearer(Function<Issuers, String> token) {
    return issuers -> "Bearer " + token.apply(issuers);
  }

  private static Function<Issuers, String> caller(String role, String scope) {
    return bearer(issuers -> issuers.first().mint(
        roles(role).andThen(claims -> claims.claim("scope", scope))));
  }

  /** The claims every rule on {@code /scoped/role} accepts. */
  static Consumer<JWTClaimsSet.Builder> read() {
    return roles("read");
  }

  private static Consumer<JWTClaimsSet.Builder> roles(String role) {
    return claims -> claims.claim("groups", List.of(role)).audience("api");
  }

  private static Consumer<JWTClaimsSet.Builder> endedAt(long secondsFromNow) {
    Instant end = TestIssuer.now().plusSeconds(secondsFromNow);
    return claims -> claims
        .issueTime(Date.from(end.minusSeconds(60)))
        .expirationTime(Date.from(end));
  }

  private static Consumer<JWTClaimsSet.Builder> startsAt(long secondsFromNow) {
    return claims -> claims.notBeforeTime(Date.from(TestIssuer.now().plusSeconds(secondsFromNow)));
  }

  /** A token whose header names the issuer's real key and whose signature is another token's. */
  private static String forged(TestIssuer signer, String issuer) {
    String token = signer.mintWithIssuer(issuer, read());
    String signature = signer.mint(roles("else"));
    return token.substring(0, token.lastIndexOf('.'))
        + signature.substring(signature.lastIndexOf('.'));
  }

  private static String shown(String issuer) {
    String printable = issuer.replaceAll("[^\\x21-\\x7e]", "?");
    return "'" + printable.substring(0, Math.min(40, printable.length())) + "'";
  }
}
