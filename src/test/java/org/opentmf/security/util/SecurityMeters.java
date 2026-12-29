package org.opentmf.security.util;

import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tag;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import lombok.experimental.UtilityClass;

/** The request counters of this library as a map, so that a test can compare all of them. */
@UtilityClass
public class SecurityMeters {

  public static final String REFUSED = "opentmf.security.requests.refused";
  public static final String ACCEPTED = "opentmf.security.tokens.accepted";

  /** The key of one refusal series. */
  public static String refused(String reason, String issuer) {
    return REFUSED + "{issuer=" + issuer + ",reason=" + reason + "}";
  }

  /** The key of one acceptance series. */
  public static String accepted(String issuer) {
    return ACCEPTED + "{issuer=" + issuer + "}";
  }

  /** Every series of both counters with its current value. */
  public static Map<String, Double> snapshot(MeterRegistry registry) {
    Map<String, Double> values = new TreeMap<>();
    for (Meter meter : registry.getMeters()) {
      String name = meter.getId().getName();
      if (REFUSED.equals(name) || ACCEPTED.equals(name)) {
        values.put(
            name + meter.getId().getTags().stream()
                .map(SecurityMeters::label)
                .collect(Collectors.joining(",", "{", "}")),
            meter.measure().iterator().next().getValue());
      }
    }
    return values;
  }

  /** The series that moved between two snapshots, with how far. */
  public static Map<String, Double> moved(Map<String, Double> before, Map<String, Double> after) {
    Map<String, Double> moved = new TreeMap<>();
    after.forEach((series, value) -> {
      double difference = value - before.getOrDefault(series, 0.0);
      if (difference != 0) {
        moved.put(series, difference);
      }
    });
    return moved;
  }

  private static String label(Tag tag) {
    return tag.getKey() + "=" + tag.getValue();
  }
}
