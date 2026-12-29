package org.opentmf.security.metrics;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.LongAdder;

/**
 * Counts the refused requests by reason and issuer, and the accepted tokens by issuer. One per
 * application: the chains of both ports count into it, and {@link RequestMetrics} reads it when
 * Micrometer is present. It knows nothing of Micrometer or of either web stack itself.
 *
 * <p>The issuer is always a configured name or {@link #NO_ISSUER}. Every series exists from the
 * start and none is ever added, so whatever a caller puts into a token, the number of series is
 * decided by the configuration.
 */
public final class RequestTally {

  /** The {@code issuer} label of a request no configured issuer applies to. */
  public static final String NO_ISSUER = "other";

  /**
   * One series of refusals.
   *
   * @param issuer the issuer's configured name, or {@link #NO_ISSUER}
   * @param reason why the requests were refused
   */
  public record Refusals(String issuer, RefusalReason reason) {}

  private final Map<Refusals, LongAdder> refused = new LinkedHashMap<>();
  private final Map<String, LongAdder> accepted = new LinkedHashMap<>();

  /**
   * Creates every series at zero.
   *
   * @param issuerNames the configured names of the trusted issuers
   */
  public RequestTally(Collection<String> issuerNames) {
    for (String name : issuerNames) {
      accepted.put(name, new LongAdder());
      RefusalReason.OF_AN_ISSUER.forEach(reason -> add(name, reason));
    }
    RefusalReason.WITHOUT_AN_ISSUER.forEach(reason -> add(NO_ISSUER, reason));
  }

  /** An issuer that is itself named {@code other} shares the series of that name. */
  private void add(String issuer, RefusalReason reason) {
    refused.putIfAbsent(new Refusals(issuer, reason), new LongAdder());
  }

  /** Counts one refused request. */
  void refused(RefusalReason reason, String issuer) {
    increment(refused.get(new Refusals(issuer, reason)));
  }

  /** Counts one token that passed every check of its issuer. */
  void accepted(String issuer) {
    increment(accepted.get(issuer));
  }

  /** Counting is never a reason for a request to fail, so a series that does not exist is not one. */
  private static void increment(LongAdder counter) {
    Optional.ofNullable(counter).ifPresent(LongAdder::increment);
  }

  /** The refusal counters by series. */
  Map<Refusals, LongAdder> refusals() {
    return Collections.unmodifiableMap(refused);
  }

  /** The counters of accepted tokens by the issuer's configured name. */
  Map<String, LongAdder> acceptances() {
    return Collections.unmodifiableMap(accepted);
  }
}
