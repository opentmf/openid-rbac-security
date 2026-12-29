package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.opentmf.security.util.SecurityMeters.accepted;
import static org.opentmf.security.util.SecurityMeters.moved;
import static org.opentmf.security.util.SecurityMeters.refused;
import static org.opentmf.security.util.SecurityMeters.snapshot;

import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.opentmf.security.RefusedRequestCells.Cell;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.jwt.JwtService;
import org.opentmf.security.util.RawHttp;
import org.opentmf.security.util.TestIssuer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * Runs {@link RefusedRequestCells} against a real server. Every cell compares all series of both
 * counters before and after the request, so a refusal counted twice, or under a second name, or
 * a series that appears out of a token's content, fails it.
 */
abstract class BaseRefusedRequestsIT {

  /** The reasons a refusal with a configured issuer can have. */
  static final List<String> REASONS_OF_AN_ISSUER = List.of(
      "unreadable", "unknown_key", "bad_signature", "expired", "not_yet_valid", "wrong_audience",
      "other", "missing_role", "missing_scope", "denied", "keys_unavailable");

  /** The reasons a refusal can have when no configured issuer applies. */
  static final List<String> REASONS_WITHOUT_AN_ISSUER = List.of(
      "no_token", "unreadable", "unknown_issuer", "other", "missing_role", "missing_scope",
      "denied");

  @LocalServerPort int serverPort;
  @LocalManagementPort int managementPort;
  @Autowired MeterRegistry registry;
  @Autowired JwtService jwtService;

  abstract Issuers issuers();

  abstract List<String> configuredNames();

  /** The path the application is served under. */
  abstract String contextPath();

  @ParameterizedTest(name = "{0}")
  @MethodSource("cells")
  void eachRequest_countsOnce_byReasonAndConfiguredIssuer(Cell cell) {
    Map<String, Double> before = snapshot(registry);

    String answer = send(cell);

    assertThat(RawHttp.status(answer)).as("status").isEqualTo(cell.status());
    Map<String, Double> expected = new TreeMap<>();
    if (cell.reason() != null) {
      expected.put(refused(cell.reason(), cell.issuer()), 1.0);
    }
    if (cell.accepted() != null) {
      expected.put(accepted(cell.accepted()), 1.0);
    }
    assertThat(moved(before, snapshot(registry))).isEqualTo(expected);
  }

  /**
   * The series are all there from the start, so that the first refusal is an increase, and they
   * are all there will ever be: requests of every kind add none.
   */
  @Test
  void theSeriesAreFixedAtStartup() {
    Set<String> expected = new TreeSet<>();
    for (String name : configuredNames()) {
      expected.add(accepted(name));
      REASONS_OF_AN_ISSUER.forEach(reason -> expected.add(refused(reason, name)));
    }
    REASONS_WITHOUT_AN_ISSUER.forEach(reason -> expected.add(refused(reason, "other")));

    for (String odd : RefusedRequestCells.ODD_ISSUERS) {
      RawHttp.send(serverPort, "GET", contextPath() + "/scoped/role", "Bearer "
          + issuers().stranger().mintWithIssuer(odd, RefusedRequestCells.read()));
    }

    assertThat(snapshot(registry).keySet()).isEqualTo(expected);
  }

  /** Only requests are counted, not the tokens the application decodes on its own account. */
  @Test
  void aTokenTheApplicationDecodesItself_isNotCounted() {
    TestIssuer issuer = issuers().first();
    String good = issuer.mint(RefusedRequestCells.read());
    String foreign = issuers().stranger()
        .mintWithIssuer(issuer.getIssuer(), RefusedRequestCells.read());
    Map<String, Double> before = snapshot(registry);

    assertThat(jwtService.decodeJwt(good)).isNotNull();
    assertThat(catchThrowable(() -> jwtService.decodeJwt(foreign))).isNotNull();

    assertThat(before).as("the counters exist").isNotEmpty();
    assertThat(moved(before, snapshot(registry))).isEmpty();
  }

  private String send(Cell cell) {
    String authorization = cell.authorization().apply(issuers());
    return cell.management()
        ? RawHttp.send(managementPort, cell.method(), cell.path(), authorization)
        : RawHttp.send(serverPort, cell.method(), contextPath() + cell.path(), authorization);
  }
}
