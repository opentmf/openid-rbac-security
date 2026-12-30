# Changelog

All notable changes to this project will be documented in this file.

## [3.5.0] - 2026-12-30

The library counts the requests it refuses, by reason and by login service. **Adopter checklist: the BOM bump, and nothing else.** No property is required, no request is answered differently, and the meters of 3.3.0 keep their names, types, units and labels. See "Metrics of refused requests" in the README.

### Added
- **`opentmf.security.requests.refused`**, a counter with the labels `reason` and `issuer`: every request answered `401`, `403` or, for want of signing keys, `503`. `reason` is one of 13 fixed values: `no_token`, `unreadable`, `unknown_issuer`, `unknown_key`, `bad_signature`, `expired`, `not_yet_valid`, `wrong_audience`, `other`, `missing_role`, `missing_scope`, `denied`, `keys_unavailable`. `issuer` is the login service's configured name, as on the `opentmf.security.jwks.*` meters, or `other`; nothing a token carries becomes a label. Prometheus: `opentmf_security_requests_refused_total`.
- **`opentmf.security.tokens.accepted`**, a counter with the label `issuer`: the bearer tokens that passed every check of their issuer. A token that a rule then denies is in it. Prometheus: `opentmf_security_tokens_accepted_total`.
- Both are always on when Micrometer is present, on servlet and reactive, for the main and the management port together. All series are registered at 0 at startup and none is added later: 18 refusal series with one login service, 29 with two, 40 with three. `management.metrics.enable.*` turns them off.

An application's own `AuthenticationEntryPoint` and `AccessDeniedHandler`, or their reactive twins, are called with the same arguments as before, and their answers are unchanged.

### Fixed
- **A reactive application without the servlet API on its class path starts again.** Since 3.1.0 it failed at startup with `NoClassDefFoundError: jakarta/servlet/Filter`, because a class of the reactive stack read a constant from its servlet twin. Applications that have the servlet API on the class path were not affected.

## [3.4.0] - 2026-12-26

Access rules can demand scopes as well as roles, and can ask for all entries of a list instead of any one. **Adopter checklist: the BOM bump, and nothing else.** No property is required, no request is answered differently, and the authorities of a caller are the same as on 3.3.0, also after `scope-claim` is set. See "Scopes" in the README.

### Added
- **`scope-claim`**, top-level and per issuer (`issuers[].scope-claim`, inheriting the top-level value): the claim that carries a token's scopes. Unset by default, and then no scope is read; there is no guessed claim name. A string claim is split on whitespace (`scope` of Keycloak and RFC 9068 tokens, `scp` of Entra user tokens), an array claim holds one scope per element (`scp` of Okta), dot notation reaches a nested claim.
- **`secure-endpoints[].scopes`**, on the main and the management port. A rule names `roles`, `scopes` or both, and what it names is required: a rule with both needs the roles **and** the scopes. A token whose issuer has no `scope-claim`, or that carries no such claim, has no scopes and is refused by a rule that names any. `roles` is no longer mandatory on a rule that names `scopes`.
- **`roles-match` and `scopes-match`**, values `any` and `all`: whether a rule's list is satisfied by one of its entries or needs every entry. Set per section as the default (`opentmf.security.roles-match`, `opentmf.security.scopes-match`, and `management.roles-match` / `management.scopes-match` for the management port, independently) and per rule as the override. The built-in default is `any`, which is what every rule did before; `roles-match: all` also works on a rule without scopes. Matching is exact and case-sensitive.
- **Scopes stay out of the authorities.** They are read from the token only to decide a rule that names `scopes`; `Authentication#getAuthorities()` returns the roles from `authorities-claim` and nothing else, with or without `scope-claim`. A scope never satisfies a role of the same name, nor a role a scope.
- **Startup checks, reachable only through the new properties:** a rule that names neither `roles` nor `scopes`, a scope that is blank or contains whitespace, and a match setting on a rule with no list for it to apply to fail the binding, each naming the rule by method and path; a rule that names `scopes` while no trusted issuer has a `scope-claim` fails startup, because no token could ever satisfy it.
- **Log lines:** once any issuer reads scopes, each issuer's `Trusting JWT issuer …` line says which claim its scopes come from, or that they are not read; a port whose rules name scopes or ask for `all` logs one `Access rules of the … port` line with its defaults; a denial by such a rule is explained at `DEBUG` (logger `org.opentmf.security.config.AccessRuleCheck`) in configuration values only.

The `403` of a rule that names scopes is the `403` every denial already had (`WWW-Authenticate: Bearer error="insufficient_scope"` with Spring Security's generic description): the response does not say which scope the endpoint requires or which scopes the token carries. The 3.1.0 status matrix is unchanged.

### Changed
- **The message of a rule without roles.** Such a rule still fails startup, and since a rule may now name scopes instead, the message is `an access rule must name roles, scopes or both.` with the rule's method and path in front.
- **`ResolvedIssuer`** (Java API, for code that uses the record directly) has a ninth component, `scopeClaim`. The constructor with the previous eight components is kept, so code that builds or reads the record compiles and links unchanged; only a record deconstruction pattern has to name the new component.
- **Built on Spring Boot 4.2.1** (3.3.0: 4.1.1), and tested on 4.0.11, 4.1.1, 4.1.2, 4.2.0 and 4.2.1. An application keeps the Spring Boot version its own build manages. The build plugins and `testcontainers-keycloak` move to their latest releases.

### Fixed
- **`jwks.readiness: true` on Spring Boot 4.2.x, only in an application whose component scan reaches `org.opentmf.security.config`.** Spring Boot 4.2 rebuilds the membership of a `readiness` group it finds. In such an application this library's beans are registered before Boot's, so the `jwks` member was lost and a pod without signing keys stayed Ready. The member now holds whatever the registration order. An application that does not scan that package was not affected, nor was any on Spring Boot 4.1.
- **`jwks.readiness: true` on Spring Boot 4.0.x, only in an application whose component scan reaches `org.opentmf.security.config`.** There this library creates the `readiness` group itself, and it called a method that Spring Boot has only since 4.1. Measured with 3.3.0 on Spring Boot 4.0.11 while the signing keys were unavailable: the readiness probe failed with a `NoSuchMethodError` on servlet and was never answered on reactive. It now answers `503`. An application that does not scan that package answered `503` before as well.

## [3.3.0] - 2026-09-17

With 3.2.1's cache-first keys a pod whose signing keys could not be fetched answered a typed `503` on every authenticated request for an hour while staying Ready, and nothing in Kubernetes or on a dashboard showed it. Not part of a BOM cut: adopters take it whenever the next `opentmf-versions` release pins it.

### Added
- **`jwks` health, behind an opt-in.** `opentmf.security.jwks.readiness: true` (default `false` — no adopter's health or readiness changes without a decision) registers a `jwks` health contributor with one component per issuer, read from the same key source the wire answers from: `UP` when a set is loaded and fresh; `UP` with `stale: true`, the age and the last failure when refreshes fail but the cached set still serves (readiness must not flip while tokens still validate; a custom `DEGRADED` status was rejected — Boot's aggregator sorts unknown statuses last and maps them to `200`); `DOWN` with the issuer, the last failure and since when, exactly when every bearer request from that issuer answers `503` — never loaded, or older than the outage TTL. The contributor is added to the `readiness` health group when Kubernetes probes are enabled (Boot's default), so the pod goes NotReady instead of serving `503`s, without touching `management.endpoint.health.group.readiness.include`; Boot's own `management.health.jwks.enabled` still switches it off. A readiness probe that finds the keys unavailable also retries the load in the background (one attempt in flight, paced by the refresh interval), so a pod heals while it is NotReady and no traffic reaches it — the probe never waits on the network.
- **Metrics, always on when Micrometer is present**, per issuer (tag `issuer`): `opentmf.security.jwks.keys` (keys in the loaded set, 0 before the first load), `opentmf.security.jwks.keys.age` (seconds since the last successful load, `NaN` before it), `opentmf.security.jwks.fetch.failures` (failed loads). Prometheus names: `opentmf_security_jwks_keys`, `opentmf_security_jwks_keys_age_seconds`, `opentmf_security_jwks_fetch_failures_total`.
- **The boot line names the host and the route.** `Signing keys of issuer 'keycloak' loaded (2 keys) from keycloak.internal (via proxy 10.0.0.1:3128).` / `… could not be loaded from login.microsoftonline.com (direct): IOException: Unable to tunnel through proxy. …` — the host only, never a path or query; a URL inside a Nimbus message is reduced to its host in the log and in the health details alike. The `503` body still names the issuer alone.
- `spring-boot-health` and `micrometer-core` as optional dependencies; each half of the new `JwksObservabilityAutoConfiguration` is conditional on its own classes, so an adopter without actuator health or without Micrometer is unaffected.

## [3.2.2] - 2026-09-16

### Fixed
- **The typed `503` shipped `Retry-After` twice (`30, 30`) in 3.2.1 when nothing in the application handled `ErrorResponseException`** — a package-scoped advice, say — and the exception fell to Spring's default resolver, which copies the exception's headers itself with `addHeader` and then `sendError`s; after `sendError` the container's response reports itself committed, so the 3.2.1 collapse-after-rendering never ran. The resolvers now see a response on which re-adding a value one of the exception's headers already carries is a no-op, so the wire carries each value exactly once whoever renders — a mapper that rebuilds the response without headers (one value, as in 3.2.1), Spring's default resolver (one value, fixed here), the bare fallback, and a resolver that sets its own different value (kept). Servlet only; consumers can stay on 3.2.1 unless they hit this shape.

## [3.2.1] - 2026-09-16

### Fixed
- **The typed `503`'s `Retry-After` reached the wire only when the application's exception mapper carried the exception's headers through.** The library handed `JwkSetUnavailableException` to the application's `HandlerExceptionResolver`s first and wrote the exception's headers only on the bare fallback path; a mapper that rebuilds the answer as `ResponseEntity.status(body.getStatus()).body(body)` — a common shape — sent the `503` without `Retry-After`. The renderer now writes the exception's headers to the response *before* delegating (a `ResponseEntity` adds its headers without resetting those already set) and once more after rendering, so a resolver that copies them itself leaves one value. Servlet only; the reactive filter already set `Retry-After` ahead of the handlers.

## [3.2.0] - 2026-09-16

The signing keys of every trusted issuer are now fetched cache-first, off the request path, and an issuer whose keys cannot be obtained answers a typed `503` instead of a `500`. **Adopter checklist: the BOM bump, and nothing else** — no new configuration is required, the 3.1.0 status matrix is unchanged, and a service whose issuers are reachable behaves as before. **An application that renders its own `503` for this outage (an interim filter, say) must remove it with the bump**, otherwise two responders compete for the same outcome; the library's answer is typed and carries `Retry-After`.

Measured on a service under an egress NetworkPolicy that blocked its issuers: the JWK set was fetched lazily on the first request thread, kept only after a success and only for five minutes, and a fetch failure surfaced as `AuthenticationServiceException`, which Spring Security rethrows — the container's `500`. This release is that fix.

### Added
- **Cache-first signing keys, per issuer** (`org.opentmf.security.jwks`): the JWK set is loaded at startup (a background warm-up once the application is ready, logged by the issuer's configured name — never its URL), refreshed in the background ahead of the cache expiry, served stale while refreshes fail for up to the outage TTL, and refreshed on an unknown key id at most twice per interval — so key rotation is picked up at the first unknown key id and a flood of unknown key ids cannot become a flood of fetches. After the first successful load no request thread ever performs a fetch again. Both stacks read the same source: one cache, one refresh thread, one warm-up per issuer, shared by the main and management ports.
- **A typed `503` for an issuer whose keys have never been obtained.** A bearer request from such an issuer answers `503 Service Unavailable` with `Retry-After` (the refresh interval) and a problem body of type `urn:opentmf:security:problem:signing-keys-unavailable` naming the issuer — rendered from inside the library, through the application's own error rendering exactly as the 3.1.0 `404`/`405` are, on servlet and reactive; no service needs a filter of its own. It is deliberately not an `AuthenticationException` (those become `401`), so a caller whose token may well be valid is not told the token is bad; a bad or expired token still answers `401`, an unknown issuer still answers `401` before any key is looked at, anonymous callers and whitelisted paths need no keys and are unaffected, and `JwtService.decodeJwt` throws the same typed `JwkSetUnavailableException` for an adopter's exception mapping to render.
- **Proxy honour.** The fetch goes through, in this order: the per-issuer `opentmf.security.issuers[].proxy` (or `opentmf.security.jwks.proxy` in single-issuer mode) as `host:port`; else the JVM's standard proxy properties (`https.proxyHost`, `http.nonProxyHosts`, …), exactly what the servlet fetch honoured before; else the process environment `HTTPS_PROXY` / `HTTP_PROXY` with `NO_PROXY` exclusions, upper- or lower-case, which the JDK never reads on its own; else direct.
- **`opentmf.security.jwks.on-startup-failure`**: `warn` (default — boot, warm up in the background, serve `503` for that issuer until a refresh succeeds, so a deployment can boot ahead of its identity provider) or `fail` (stop the application, naming the issuers, when the keys of *no* issuer could be loaded; one live issuer is enough to boot).
- **`opentmf.security.jwks.*`** tuning, every default equal to the previous behaviour for a reachable issuer: `cache-ttl` (5m — Nimbus's default, as before), `outage-ttl` (24h), `refresh-interval` (30s), `connect-timeout` and `read-timeout` (unset: the JVM's `sun.net.client.defaultConnectTimeout` / `defaultReadTimeout` the previous fetch honoured, then 30s).
- A `classpath:` JWK set inside a jar — the shape a Boot fat jar gives it — now loads. Before, its `jar:` URL was handed to the HTTP decoder, which fails every bearer request with a `500`; exploded classpaths (every test) were unaffected. Any resource that is not an `http(s)` URL is read through its stream, with no network and no warm-up failure.

### Changed
- **The one deliberate behaviour change for a reachable issuer:** a deployment that exports `HTTPS_PROXY` (and does not list the identity provider's host in `NO_PROXY`) fetched the JWK set *directly* before 3.2.0, because Java ignores the environment; from 3.2.0 it goes through that proxy, like every other egress in the estate. If some environment exported `HTTPS_PROXY` while reaching the identity provider directly, that is where 3.2.0 surfaces it — set `NO_PROXY` or the per-issuer `proxy` accordingly.
- The reactive fetch honours the JVM's proxy properties, which it never did, and gains a read timeout it never had; the key lookup runs on `boundedElastic`, never on an event-loop thread.
- `ServletJwtSupport` and `ReactiveJwtSupport` take the shared `TrustedIssuerKeys` as a second constructor argument; the new stack-neutral `JwksAutoConfiguration` provides it. Consumers that construct these support classes themselves (none known) pass it explicitly.
- The library's `ServletResourceRetriever`, `ReactiveResourceRetriever` and `ResourceRetrieverSupport` are removed; the retriever is `org.opentmf.security.jwks.JwkSetRetriever`, package-private.

## [3.1.0] - 2026-09-15

**BREAKING — every request is now answered by a fixed HTTP-status matrix, evaluated before authentication and before the access rules: (1) no handler for the path → `404`, anonymous or authenticated; (2) the path exists but the method is not implemented on it — unknown method names included → `405` with **no `Allow` header**; (3) no token or an invalid one → `401`; (4) a valid token without the role → `403`.** Anything that relied on `401`/`403` for an unknown path, on the `Allow` header of a `405`, on `401` for an anonymous unimplemented method, or on `unmatched-method-response: deny` changes with this release. Before this release an unknown path answered `401`/`403` because the rules ran before any `404` could; this release is that reordering. The matrix is not configurable.

### Changed
- **An unknown path answers `404` for every caller, token or no token.** The library asks the same `HandlerMapping`s the dispatcher uses whether any handler serves the path, before the bearer-token filter and the access rules run, and answers `404` when none does — a whitelisted prefix with nothing behind it and a path variable that carries a `/` and falls off the route table included. Previously such a path fell to `other-endpoints` and answered `401` (anonymous) or `403` (authenticated). Path existence is no longer withheld from anonymous callers; that non-disclosure posture is dropped.
- **A method the path does not implement answers `405` for every caller — and the `405` carries no `Allow` header.** 3.0.0 answered `405` with `Allow` only to authenticated callers and `401` to anonymous ones; now the answer does not depend on the caller, and there is nothing to allow on a `405`. Unknown method names (`PROPFIND`, `BREW`) get the same `405`: the library registers a strict firewall (`HttpFirewall` on servlet, `ServerWebExchangeFirewall` on reactive) that lets any method name through, where Spring Security's default rejected them with `400` and Boot's error JSON before any filter ran. Everything else the firewall guards is unchanged, and a consumer's own firewall bean takes precedence.
- **The `404` and `405` bodies are the application's own error rendering.** The library hands the application the very exceptions Spring raises natively — `NoHandlerFoundException` and `HttpRequestMethodNotSupportedException` on servlet (the latter naming no supported methods, so no `Allow` can be derived), a `ResponseStatusException` and `MethodNotAllowedException` on reactive — through its `HandlerExceptionResolver`s / `WebExceptionHandler`s, exactly as the dispatcher would. A `@ControllerAdvice`, `ProblemDetail` handler or TMF-`Error` renderer answers these the way it answers everything else; without one, the application gets what it would get natively (Spring's default resolver and, on servlet, the container's error page). 3.0.0's `405` was bodiless.
- **Whitelisted and blacklisted paths are subject to the matrix first.** A blacklisted path no longer answers a uniform `403`: unmapped, it is `404`; an unimplemented method on it is `405`; only an existing path and method reach the rule. `whitelist`, `blacklist` and `other-endpoints` keep their meaning for mapped paths and implemented methods.
- **Plain `OPTIONS` is an existing method.** Spring answers it for every mapped path, so it follows rows 3 and 4: `401` without a token, and with a valid token Spring's own `200` + `Allow` (declared methods, `HEAD` where `GET` is declared, `OPTIONS`) — natively where the rules permit the path, from the library (decorating the access-denied handler, which is not invoked for it) where they deny it. Unchanged from 3.0.0 in effect; the `Allow` ban applies to `405` only.
- **The management port follows the same matrix**, answered from the management context's own handler mappings and rendered through its exception resolvers — which on the servlet stack walk up to the main context's, so the application's error rendering appears there too. An actuator path that is not exposed is `404`; a method the actuator does not serve is `405`; `401`/`403` only for an existing path and method. Alerts keyed on `401`/`403` from that port need `404` and `405` added.
- Every `HandlerMapping` now contributes to "the path is served", in the dispatcher's order: functional routes (`RouterFunction`), resource handlers and consumer-registered mappings, not only annotation-based controllers as in 3.0.0. A static-resource handler claims a path only when the resource actually resolves — Boot maps one to `/**` by default, and without that check no path would ever be `404` — and it implements `GET`/`HEAD`, so other methods on a static file are `405`. A request the container dispatches to a servlet other than Spring MVC's (an H2 console, a JAX-RS engine) bypasses the matrix and goes to the access rules as before.
- The access-denied handler installed by default (the RFC 6750 bearer handler, when the consumer supplies none) and the consumer-supplied one are decorated only for the `OPTIONS` answer above; every `403` still reaches the consumer's handler, so a `403` audit hook sees every denial except a plain `OPTIONS` — 3.0.0 also bypassed it for the `405`, which no longer exists as a denial.
- Build-only tooling bumps with no effect on the published artifact: maven-compiler-plugin 3.16.0, Surefire/Failsafe 3.6.0, sonar-maven-plugin 5.8.0.7211.

### Removed
- **`opentmf.security.unmatched-method-response` and `opentmf.security.management.unmatched-method-response`.** The matrix is not configurable, so the `deny` opt-out — the pre-3.0.0 uniform `403` — is gone. Because Boot ignores an unknown property without a word, a configuration that still sets either **fails at startup** with a message naming the property and the matrix that replaced it; a deployment that set `deny` to keep its method surface undisclosed would otherwise have started disclosing it silently. Remove the property.
- The `405`'s `Allow` header, the bodiless `405`, the `401` for an anonymous unimplemented method, and the uniform `403` for blacklisted paths, all described above. `UnmatchedMethodResponse`, `MethodNotAllowedAccessDeniedHandler`, `MethodNotAllowedServerAccessDeniedHandler`, `BlacklistDecision` and `ReactiveBlacklistDenial` are removed from the public API; `EndpointRules.allowedFor` is replaced by `EndpointRules.answerFor`, which returns the matrix row.

### Added
- `ServletHttpStatusMatrixFilter` / `ReactiveHttpStatusMatrixFilter`, installed before the bearer-token filter in all four chains (main and management, servlet and reactive), and `OptionsAccessDeniedHandler` / `OptionsServerAccessDeniedHandler`, decorating the access-denied handler for the `OPTIONS` answer. Both resolvers now consult every `HandlerMapping` of the dispatching context through a probe request whose attributes are its own, so nothing a mapping caches while answering leaks into the request the dispatcher parses for itself.
- `RetiredPropertyGuard`, registered by the stack-neutral `AccessRuleBindingAutoConfiguration`, which refuses a configuration that still sets a retired property; the names live in `OpenTmfSecurityProperties.RETIRED_PROPERTIES`.
- Contract tests for the matrix as a table (`ServletHttpStatusMatrixIT`, `ReactiveHttpStatusMatrixIT`, and the management-port twins), run through a real Tomcat / Netty so that unknown method names, the firewall, the context path and the container's error dispatch are all in play; every cell asserts the status, the origin of the body and that no `405` carries `Allow`.
- README: the "HTTP method semantics" section is replaced by "The HTTP-status matrix", covering the four rows, what "the path is served" means, whose body the `404`/`405` carry, plain `OPTIONS`, unknown method names and the firewall, the retired property, and CORS.

## [3.0.0] - 2026-08-31

This release changes how a denied request is answered when the HTTP method, rather than the caller's authority, is what makes it unservable. It is a major version because the default answer changes: see `unmatched-method-response` under Changed. **Read the Removed section before upgrading: a configuration that names `HEAD`, `OPTIONS` or `TRACE` — or any non-upper-case method value — in `secure-endpoints` or `allowed-endpoints` will no longer start.**

### Removed
- **`opentmf.security.secure-endpoints[].method` and `allowed-endpoints[].method` now accept only `GET`, `POST`, `PUT`, `PATCH` and `DELETE`** (on the management section too). Any other value — `HEAD`, `OPTIONS`, `TRACE`, `CONNECT` — fails to bind and the application does not start.
  - **If you have `method: HEAD` entries, delete them.** A `GET` rule now covers `HEAD` automatically, with the same roles (see Changed). Keeping a separate `HEAD` entry was never reliable anyway: the two rules would both match, and Spring Security applies the first registered one, so the second silently had no effect.
  - **If you have `method: OPTIONS` entries, delete them and configure CORS instead.** An `OPTIONS` rule cannot make a browser pre-flight succeed — that needs `Access-Control-Allow-Origin` headers, which only a `CorsConfigurationSource` bean or MVC `addCorsMappings` can produce. Plain `OPTIONS` requests are now answered from the application's own handler mappings without needing a rule.
  - These two are the entries most likely to exist, because they are the natural workarounds for the two defects this release fixes.
- **A misspelled method value that lenient binding would accept — `get`, `Get`, `G-E-T`, a stray space — now fails at startup, with a message naming the entry.** Under the previous `HttpMethod` type, Boot bound `method: get` through `HttpMethod.valueOf`, which is case-preserving, and both stacks compare the verb by exact string against the request's `GET`. Such a rule therefore never matched: the path fell through to `other-endpoints` and was denied — the rule was dead. Boot's relaxed enum binding would silently bring it to life on upgrade (an `allowed-endpoints` entry becoming anonymous `permitAll` with no warning), so this release rejects non-upper-case values with a startup check over the raw configuration instead: the application does not start until the entry is reviewed and written upper-case. A rule that was dead can only come alive deliberately.

### Changed
- **A `GET` access rule now also covers `HEAD` on the same path, with the same roles.** Spring MVC and WebFlux both serve `HEAD` from the handler mapped to `GET`, so the security chain was refusing requests the framework would have answered — every `HEAD` probe from a monitoring agent, reverse proxy, health checker or link checker against a `GET`-listed endpoint returned `403`. There is no opt-out; a rule that grants `GET` cannot meaningfully withhold `HEAD`, which returns the same headers and no body.
  - **This tightens as well as loosens, and the tightening is the one that will page you.** Because a `GET` rule never matched `HEAD` before, a `HEAD` request fell through to `other-endpoints` — so under `allow` it was served anonymously, and under `authenticated` any valid token sufficed. It now matches the `GET` rule and carries that rule's roles: the same anonymous probe gets **401**, and a token without the role gets **403**. The management section defaults to `other-endpoints: authenticated`, so a role-restricted management `GET` rule tightens `HEAD` there **by default**. If a load balancer or uptime check `HEAD`s a path covered by a `secure-endpoints` rule, it must now present that rule's roles, or the path needs a `whitelist` entry.
- **A denied request for a method the application does not implement now answers `405 Method Not Allowed` with an `Allow` header, instead of `403`.** Sending `PUT` to a resource that supports only `GET` and `DELETE` is not an authorization failure, and answering `403` told callers they lacked permission for something that does not exist. Governed by the new `unmatched-method-response` property, which defaults to `method-not-allowed`; set it to `deny` to restore the previous uniform `403`.
  - **A method the application *does* implement still answers `403`.** If the code has `DELETE /car/{id}` and the access rules withhold it, that is a genuine authorization answer and is unchanged. Only methods with no handler behind them are relabelled.
  - **An anonymous request still answers `401`.** The set of methods an application implements is only ever disclosed to a caller who has already authenticated.
  - Blacklisted paths answer `403` uniformly with no `Allow` header, disclosing nothing about what they implement.
  - The `405` response has no body, and a consumer-supplied `AccessDeniedHandler` is not invoked for it. That handler still renders every other denial, including the `403` cases above.
  - The behaviour applies to **every authenticated caller, however the request authenticated**. The denied-request handler is installed on the exception-handling slot, which covers denials of non-bearer authentications too — an application adding its own pre-authentication mechanism beside this library gets the same answers as a bearer caller. Without a consumer-supplied handler, the delegate for the remaining `403` denials is the RFC 6750 bearer handler (status plus `WWW-Authenticate`, empty body), so a non-bearer caller's denial now takes that shape instead of the framework's default error page.
  - The `Allow` header names methods in a fixed canonical order — `GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, TRACE`, the last two appearing only when the application itself maps them — deterministic run after run and identical on both stacks, with the same delimiter Spring's own responses use on each path. (Spring's own ordering follows its registry's per-JVM-salted iteration and declaration order, neither reproducible from outside, so a stable order is imposed instead; contract tests can rely on this one.)
- **A plain `OPTIONS` request on a served path now answers `200 OK` with an `Allow` header** rather than `403`, matching what Spring answers when the request reaches the dispatcher. This is not CORS: a pre-flight still requires the service to configure a `CorsConfigurationSource`.
- Upgraded the managed Spring Boot version to 4.1.1 (from 4.1.0). This library imports `spring-boot-dependencies` as a BOM rather than inheriting the starter parent, so a consumer's own dependency management still wins and nobody is forced to upgrade in lockstep.

### Added
- **`opentmf.security.unmatched-method-response`** and its management-port twin `opentmf.security.management.unmatched-method-response`: `method-not-allowed` (default) or `deny`. Both sections default the same way.
- The advertised `Allow` set is read from the application's own handler mappings — the same `RequestMappingInfo` objects Spring dispatches with — so it reports what the code actually supports rather than what the access rules happen to list. Access rules are deployment configuration and can omit an endpoint that exists or name one that does not; `Allow` is defined as the methods the *resource* supports. Only annotation-based controllers contribute: a path served solely by a functional route or resource handler keeps answering `403`. Controllers still mapped through the deprecated Ant-style matching are covered too, each mapping resolved with its own configured `UrlPathHelper`.
- The handler mappings are read live on every such denial, so mappings registered or removed at runtime (`registerMapping`, refreshed scopes) are answered for; only the handler-mapping bean lookup itself is cached, and it is primed at startup off the request path — on the reactive stack the first denial would otherwise pay for it on a Netty event-loop thread.
- On the reactive stack the `Allow` header is emitted even though Spring Boot's own `DefaultErrorWebExceptionHandler` drops it when WebFlux raises `MethodNotAllowedException` natively. RFC 9110 requires a `405` to carry `Allow`, so this library sends it rather than reproducing the omission.
- README gained an "HTTP method semantics" section covering the `HEAD` rule, the `405` behaviour and its limits, and why CORS pre-flight is a separate problem with a genuine servlet/reactive difference.

## [2.3.0] - 2026-08-05

### Added
- **Multi-issuer resource-server support.** A service can now validate tokens from several identity providers at once — for example Entra ID for user-driven calls and Keycloak for service-to-service calls on the same endpoints — via the new `opentmf.security.issuers` list. Each entry declares its own `issuer`, `jwk-set-uri`, claim mapping and optional audience restriction. **Consumers that do not configure `issuers` see zero behavior change**: the existing `jwk-set-uri` and claim properties keep working exactly as before, including the classpath/file JWK set support, and single-issuer mode continues not to check the `iss` claim.
- Incoming tokens are routed to the entry whose `issuer` matches their `iss` claim, and that entry's decoder validates signature, issuer, expiry and audience. A token whose issuer matches no entry — or that carries no `iss` at all — is rejected with `401 invalid_token`; there is deliberately no fallback issuer.
- Per-issuer claim mapping normalizes each provider's token shape onto the same internal role vocabulary, so `secure-endpoints`, `whitelist`, `blacklist` and `other-endpoints` are written once and never fork per provider. An entry inherits `user-claim`, `fallback-user-claims` and `authorities-claim` from the top-level properties unless it declares its own, so the common vocabulary is configured once and only the deviating issuer overrides it.
- Optional per-issuer `audiences`. When set, a token is rejected unless its `aud` claim contains one of the listed values. Recommended for providers that mint tokens for many applications from a single tenant (Entra in particular), where issuer validation alone would accept a token issued to a different application of the same tenant. Empty by default, so enabling it is an explicit decision and requires no change in calling services.
- The `JwtDecoder` / `ReactiveJwtDecoder` bean routes by issuer in multi-issuer mode, so `JwtService` and any consumer decoding tokens outside the filter chain keep working across every trusted issuer rather than being pinned to one.
- The management-port chain trusts the same set of issuers as the main port on both stacks, since a scraper's JWT may legitimately come from either provider.
- Boot-time validation of the trust declaration: configuring both `jwk-set-uri` and `issuers`, or neither, fails startup with a named error, as do a duplicate `issuer` value (routing would be ambiguous) or a duplicate `name`. Each entry requires `issuer` and `jwk-set-uri`.
- README gained a "Multiple trusted issuers" section covering the dual-issuer configuration, the normalization principle, token routing, audience-validation rollout, and the Entra pitfalls that bite in the field (tenant- and version-specific issuer values, App Roles over truncating group claims, `oid` as the stable principal).

### Changed
- Upgraded to Spring Boot 4.1.0 (from 4.0.6), which brings Spring Security 7.1.0; Spring Framework stays at 7.0.8. The library imports `spring-boot-dependencies` as a BOM rather than inheriting the starter parent, so a consumer's own dependency management still wins — consumers on Boot 4.0 keep their resolved versions and are not forced to upgrade in lockstep. No API this library calls was deprecated or removed in the move.
- Build-only and test-only tooling bumps with no effect on the published artifact: JaCoCo 0.8.15, Surefire/Failsafe 3.5.6, Enforcer 3.6.3, sonar-maven-plugin 5.7.0.6970, central-publishing-maven-plugin 0.11.0, testcontainers-keycloak 4.3.1 (the Keycloak image the integration tests run against stays pinned at 26.6).
- `opentmf.security.jwk-set-uri` is no longer annotated `@NotNull` on its own; the requirement moved to a cross-field rule stating that exactly one of `jwk-set-uri` or `issuers` must be configured. A configuration that declares neither still fails to boot, with a clearer message.
- The custom 401/403 handler beans introduced in 2.2.0 continue to apply unchanged in multi-issuer mode, where token validation runs through an authentication-manager resolver rather than the `jwt()` configurer. Covered by regression tests.

### Notes
- Spring Security 7.1 normalizes `JwtAuthenticationToken.getName()` to return `""` instead of `null` when no principal name was supplied. This library only supplies `null` in the degenerate case where a token carries neither the configured `user-claim`, nor any `fallback-user-claims`, nor a `sub` — which it already logs a `WARN` for. Behavior is otherwise unchanged, and no configuration needs revisiting.

## [2.2.0] - 2026-07-30

### Added
- **Pluggable 401/403 response handlers for the main port.** Consumers can now take over the rendering of authentication (401) and URL-authorization (403) failures, which are decided in the security filter chain before the `DispatcherServlet` / `DispatcherHandler` and therefore never reach a `@RestControllerAdvice`. The switch is bean presence — no new configuration properties. Servlet consumers define `AuthenticationEntryPoint` and/or `AccessDeniedHandler` beans; reactive consumers define `ServerAuthenticationEntryPoint` and/or `ServerAccessDeniedHandler` beans. **Consumers that define no such beans see zero behavior change** — the RFC 6750 defaults (status + `WWW-Authenticate` header, empty body) remain exactly as before.
- A supplied handler is applied at both relevant points of the chain: the bearer-token path (invalid/expired/malformed tokens, insufficient scope) and the exception-translation path (no token on a protected URL, role-based denials). Each handler is independent; defining only one of the two is supported.
- If multiple candidate beans of one handler type exist, the library refuses to guess: it logs a `WARN` naming all candidates and keeps the Spring Security default for that handler. Marking one candidate `@Primary` resolves the ambiguity.
- README gained a "Customizing 401/403 responses" section with the plain-beans recipe, the per-stack "one place for all error rendering" recipes (servlet: delegate to `handlerExceptionResolver`; reactive: shared renderer component, including why the `Mono.error` delegate variant is a 500-producing trap), and a matrix of which failure takes which path.
- Method-security (`@PreAuthorize`) denials keep flowing to consumer advice unchanged, and the management port deliberately keeps the RFC 6750 defaults — custom handlers apply to the main port only.

### Changed
- `ReactiveResourceRetriever.getKeys(SignedJWT)` is now `getKeys()` — the parameter was unused
  (the retriever always returns the full JWK set from the configured resource; key selection
  happens in the decoder). Only relevant to consumers calling this internal wiring utility
  directly, which the library never required.

### Fixed
- **Servlet management-port security (introduced in 2.1.0) was ineffective.** On the servlet stack, Spring Boot's `ServletManagementChildContextConfiguration` exposes the *parent* context's `springSecurityFilterChain` inside the management child context, overriding the child's own `@EnableWebSecurity` setup — so the management `SecurityFilterChain` this library registered in the child context was built but never consulted, and the management port was actually governed by the main-port rules (with the default catch-all `deny`, all actuator endpoints — including `/actuator/health` — required authorization and probes would receive 401 regardless of the `opentmf.security.management.*` configuration). The management chain is now registered in the main context, matched by the request's local port (captured from the management server's `WebServerInitializedEvent`, so random ports work), at highest precedence. Servlet consumers with a separate management port now get the behavior documented in 2.1.0: the `opentmf.security.management.*` block (or its defaults) genuinely governs the management port. The reactive stack was not affected — its child context builds and uses its own `SecurityWebFilterChain`.
- The defect was masked in this library's own integration tests by the test application's component scan leaking the management chain into the main context; the test application now excludes `@ManagementContextConfiguration` classes from scanning, and the management ITs assert the enforced behavior for real.

## [2.1.0] - 2026-04-24

### Changed
- **Behavior change for consumers with `management.server.port` set to a value different from `server.port`.** Actuator endpoints on the management port that were previously reachable anonymously now require an authenticated JWT, except for the default `whitelist` (`/actuator/health`, `/actuator/health/**`, `/actuator/info`). Consumers that scrape `/actuator/prometheus`, `/actuator/metrics`, `/actuator/loggers`, or any other non-default management endpoint without authentication must either add those paths to the new `opentmf.security.management.whitelist` property, or reconfigure their scraper to present a JWT. Consumers who do not set `management.server.port`, or who set it equal to `server.port`, are unaffected (the main-port filter chain already governed those endpoints).

### Added
- **`opentmf.security.other-endpoints` for the main port.** New top-level enum property controlling the catch-all policy for requests not matched by `blacklist`, `whitelist`, `allowed-endpoints`, or `secure-endpoints`. Values: `allow` (permit anonymously), `deny`, `authenticated` (require any valid JWT). Defaults to `deny`, preserving the historical hard-coded behavior — consumers who never set this property see no functional difference.
- **JWT-authenticated management port.** When consumers set `management.server.port` to a value different from `server.port`, the library now registers a second `SecurityFilterChain` (servlet) / `SecurityWebFilterChain` (reactive) in the management child `ApplicationContext`. The chain reuses the existing `JwtDecoder` and authorities converter from the parent context, so no JWT wiring is duplicated.
- New configuration section `opentmf.security.management`. Property names mirror the main-port section so configuration knowledge transfers directly:
  - `blacklist` (paths denied for all HTTP methods).
  - `whitelist` (defaults to `/actuator/health`, `/actuator/health/**`, `/actuator/info` — commonly probed by infrastructure without auth).
  - `allowed-endpoints` (method-specific paths that bypass authentication).
  - `secure-endpoints` (role-gated method-specific paths).
  - `other-endpoints` (catch-all policy; same enum as the main port, but defaults to `authenticated` instead of `deny`). The default differs because actuator endpoints are well-known and most consumers want every exposed endpoint reachable with any valid JWT without enumerating each one. Set to `deny` for main-port-style symmetry.
- Registered via a new `META-INF/spring/org.springframework.boot.actuate.autoconfigure.web.ManagementContextConfiguration.imports` file and gated by `OnSeparateManagementPortCondition`, so the management auto-configs only load into the management child context and only when the two ports genuinely differ.
- Startup `WARN` logs for two misconfiguration cases, gated on actuator being on the classpath:
  - `opentmf.security.management.*` configured but ports coincide (block will be ignored — consumer probably expected otherwise).
  - Ports differ but no `management` block configured (library defaults govern — consumer who scrapes `/actuator/prometheus` etc. without a JWT likely needs to add it to `whitelist`).
- `spring-boot-actuator-autoconfigure` declared as an optional dependency so the new code compiles; consumers must bring `spring-boot-starter-actuator` themselves to activate the management-port behavior.

### Notes
- Spring Boot's own `management.endpoint.env.show-values: when_authorized` (and `show-components`) now works as intended when this library is on the classpath — previously the check always returned "unauthorized" on a separate management port because no filter populated the `SecurityContext`.
- Source and binary compatibility preserved. No public API removed; only additions. Consumers who never set `management.server.port` see no functional difference.

## [2.0.0] - 2026-03-24

### Changed
- **Breaking:** Upgraded to Spring Boot 4.0.4 (from 3.5.9), bringing Spring Framework 7.x, Spring Security 7.0, Jackson 3, and Testcontainers 2.0.
- Replaced `spring-boot-starter-parent` with `spring-boot-dependencies` BOM in `<dependencyManagement>`, allowing consumers to use their own parent POM.
- Renamed starter dependencies to match Boot 4 conventions:
  - `spring-boot-starter-web` -> `spring-boot-starter-webmvc`
  - `spring-boot-starter-oauth2-resource-server` -> `spring-boot-starter-security-oauth2-resource-server`
  - `spring-boot-starter-test` / `spring-security-test` -> `spring-boot-starter-webmvc-test`, `spring-boot-starter-webflux-test`, `spring-boot-starter-security-test`
- Migrated Jackson 2 annotations to Jackson 3 (`tools.jackson.databind`).
- Made auto-configuration `@Bean` methods package-private per Boot 4 convention.
- Removed `@AutoConfigureAfter(WebClientAutoConfiguration.class)` from `ServletSecurityAutoConfiguration` (class relocated to a separate module in Boot 4).
- Updated `@AutoConfigureMockMvc` import to new Boot 4 package (`org.springframework.boot.webmvc.test.autoconfigure`).
- Testcontainers artifact renamed from `junit-jupiter` to `testcontainers-junit-jupiter` (TC 2.0).
- Added `-parameters` compiler flag (required by Spring Framework 7).
- Bumped minimum Maven version from 3.6.3 to 3.9.0.

## [1.1.1] - 2025-06-15

### Added
- `fallback-user-claims` configuration property to support fallback claim extraction when the primary `user-claim` is not present in the JWT token. This enables support for both password grant tokens (with user claims like `email`) and client_credentials grant tokens (with service claims like `client_id`, `azp`, `appid`). The fallback mechanism tries claims in order and falls back to JWT `sub` if none are found.

## [1.1.0] - 2025-05-01

### Changed
- Initial Open Source Release, replacing `pia` with `opentmf`.

## [1.0.9]

### Fixed
- Fixed cors headers configuration to obey the application configuration.

## [1.0.8]

### Fixed
- Fixed `jwk-set-uri` local file retrievals for enabling easier integration tests.

## [1.0.7]

### Fixed
- Fixed conditional typo on `configureWhitelist` in `ServletSecurityAutoConfiguration`.

## [1.0.6]

### Changed
- Both `whitelist` and `blacklist` have been made optional.

## [1.0.5]

### Fixed
- Fixed the support for handling deeper levels for `authorities-claim`.

## [1.0.4]

### Fixed
- Support deeper levels for `authorities-claim`.

## [1.0.3]

### Changed
- Removed blocking hardcoded swagger endpoints.

### Added
- New configuration property `blacklist` that allows specifying endpoints to be blocked.

## [1.0.2]

### Changed
- **Breaking:** Configuration prefix is now `pia.security`.

## [1.0.1]

### Added
- Started including source code in releases.
- Started allowing local file for `jwk-set-uri`.

## [1.0.0]

### Added
- Initial revision.
