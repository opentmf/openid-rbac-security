package org.opentmf.security.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.util.List;
import java.util.concurrent.atomic.LongAdder;
import org.junit.jupiter.api.Test;
import org.opentmf.security.metrics.RequestTally.Refusals;

/** The bound of the series, and that counting cannot break a request. */
class RequestTallyTest {

  @Test
  void theNumberOfSeries_dependsOnTheConfigurationAlone() {
    assertThat(new RequestTally(List.of("a")).refusals()).hasSize(18);
    assertThat(new RequestTally(List.of("a", "b")).refusals()).hasSize(29);
    assertThat(new RequestTally(List.of("a", "b", "c")).refusals()).hasSize(40);
    assertThat(new RequestTally(List.of("a", "b", "c")).acceptances()).hasSize(3);
  }

  /** Two counters under one label set would show only the first of them. */
  @Test
  void anIssuerNamedOther_sharesTheSeriesOfRequestsWithoutAnIssuer() {
    RequestTally tally = new RequestTally(List.of("other"));

    tally.refused(RefusalReason.EXPIRED, "other");
    tally.refused(RefusalReason.NO_TOKEN, RequestTally.NO_ISSUER);

    assertThat(tally.refusals()).hasSize(RefusalReason.values().length);
    assertThat(count(tally, RefusalReason.EXPIRED)).isEqualTo(1);
    assertThat(count(tally, RefusalReason.NO_TOKEN)).isEqualTo(1);
  }

  @Test
  void aNameThatIsNotConfigured_isNeitherCountedNorAnError() {
    RequestTally tally = new RequestTally(List.of("a"));

    assertThatCode(() -> {
      tally.refused(RefusalReason.EXPIRED, "https://not.configured.test");
      tally.accepted("https://not.configured.test");
    }).doesNotThrowAnyException();

    assertThat(tally.refusals().values()).extracting(LongAdder::sum).containsOnly(0L);
    assertThat(tally.acceptances()).containsOnlyKeys("a");
  }

  private static long count(RequestTally tally, RefusalReason reason) {
    return tally.refusals().get(new Refusals("other", reason)).sum();
  }
}
