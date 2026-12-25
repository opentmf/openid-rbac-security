package org.opentmf.security.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroup;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroups;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

/**
 * The {@code jwks} member of the {@code readiness} group does not depend on whether this library's
 * beans are registered before or after Boot's: Spring Boot 4.2 rebuilds the membership of a group
 * it finds, so a member added before Boot's own processing would be lost.
 */
class JwksReadinessOrderTest {

  /** The usual application: Boot's health beans are registered first. */
  @Configuration(proxyBeanMethods = false)
  @EnableAutoConfiguration
  static class RegisteredAfterBoot {}

  /** An application whose component scan reaches the library: its beans are registered first. */
  @Configuration(proxyBeanMethods = false)
  @EnableAutoConfiguration
  @Import(JwksObservabilityAutoConfiguration.Readiness.class)
  static class RegisteredBeforeBoot {}

  @ParameterizedTest
  @ValueSource(classes = {RegisteredAfterBoot.class, RegisteredBeforeBoot.class})
  void optedIn_readinessHasJwks_inEitherOrder(Class<?> application) {
    new WebApplicationContextRunner()
        .withUserConfiguration(application)
        .withPropertyValues(
            "opentmf.security.jwk-set-uri=classpath:jwk-set.json",
            "opentmf.security.jwks.readiness=true")
        .run(context -> {
          assertThat(context).hasNotFailed();
          HealthEndpointGroups groups = context.getBean(HealthEndpointGroups.class);
          HealthEndpointGroup readiness = groups.get("readiness");
          assertThat(readiness.isMember("jwks")).isTrue();
          assertThat(readiness.isMember("readinessState")).isTrue();
          assertThat(groups.get("liveness").isMember("jwks")).isFalse();
        });
  }
}
