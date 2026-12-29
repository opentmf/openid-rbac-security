package org.opentmf.security.metrics;

import io.micrometer.core.instrument.FunctionCounter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import java.util.concurrent.atomic.LongAdder;
import lombok.RequiredArgsConstructor;

/**
 * The {@link RequestTally} on the dashboards: {@code opentmf.security.requests.refused} by
 * {@code reason} and {@code issuer}, and {@code opentmf.security.tokens.accepted} by
 * {@code issuer}. Always on when Micrometer is present, like the meters of the signing keys, and
 * every series is registered at zero, so that the first refusal already shows as an increase.
 */
@RequiredArgsConstructor
public class RequestMetrics implements MeterBinder {

  static final String REFUSED = "opentmf.security.requests.refused";
  static final String ACCEPTED = "opentmf.security.tokens.accepted";
  static final String ISSUER = "issuer";
  static final String REASON = "reason";

  private final RequestTally tally;

  @Override
  public void bindTo(MeterRegistry registry) {
    tally.refusals().forEach((series, count) ->
        FunctionCounter.builder(REFUSED, count, LongAdder::sum)
            .description("Requests refused, by reason and by the configured issuer")
            .tag(ISSUER, series.issuer())
            .tag(REASON, series.reason().label())
            .register(registry));
    tally.acceptances().forEach((issuer, count) ->
        FunctionCounter.builder(ACCEPTED, count, LongAdder::sum)
            .description("Bearer tokens accepted, by the configured issuer")
            .tag(ISSUER, issuer)
            .register(registry));
  }
}
