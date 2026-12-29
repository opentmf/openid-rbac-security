package org.opentmf.security.config;

import io.micrometer.core.instrument.MeterRegistry;
import java.time.Clock;
import org.opentmf.security.jwks.JwksHealthContributor;
import org.opentmf.security.jwks.JwksMetrics;
import org.opentmf.security.jwks.JwksReadinessGroupPostProcessor;
import org.opentmf.security.jwks.TrustedIssuerKeys;
import org.opentmf.security.metrics.RequestMetrics;
import org.opentmf.security.metrics.RequestTally;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.health.autoconfigure.contributor.ConditionalOnEnabledHealthIndicator;
import org.springframework.boot.health.contributor.HealthContributor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

/**
 * What the library tells the platform: the {@code jwks} health contributor and its readiness
 * membership behind {@code opentmf.security.jwks.readiness} (off by default — no adopter's health
 * or readiness changes without a decision), and the metrics of the signing keys and of the
 * requests, always on when Micrometer is present. Each half is conditional on its own classes, so an adopter without actuator health
 * or without Micrometer is unaffected.
 *
 * @author Gokhan Demir
 */
@AutoConfiguration(after = JwksAutoConfiguration.class)
public class JwksObservabilityAutoConfiguration {

  private JwksObservabilityAutoConfiguration() {
    // Only the nested configurations hold beans.
  }

  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(HealthContributor.class)
  @ConditionalOnBooleanProperty("opentmf.security.jwks.readiness")
  static class Readiness {

    @Bean
    @ConditionalOnEnabledHealthIndicator("jwks")
    HealthContributor jwksHealthContributor(TrustedIssuerKeys keys) {
      return new JwksHealthContributor(keys.issuers(), Clock.systemUTC());
    }

    @Bean
    @ConditionalOnEnabledHealthIndicator("jwks")
    static JwksReadinessGroupPostProcessor jwksReadinessGroupPostProcessor(
        Environment environment) {
      return new JwksReadinessGroupPostProcessor(environment);
    }
  }

  @Configuration(proxyBeanMethods = false)
  @ConditionalOnClass(MeterRegistry.class)
  static class Metrics {

    @Bean
    JwksMetrics jwksMetrics(TrustedIssuerKeys keys) {
      return new JwksMetrics(keys.issuers(), Clock.systemUTC());
    }

    @Bean
    RequestMetrics openTmfSecurityRequestMetrics(RequestTally tally) {
      return new RequestMetrics(tally);
    }
  }
}
