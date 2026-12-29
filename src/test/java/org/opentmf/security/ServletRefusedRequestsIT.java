package org.opentmf.security;

import java.util.List;
import java.util.stream.Stream;
import org.opentmf.security.RefusedRequestCells.Cell;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Refusals and accepted tokens on the servlet stack, with two trusted issuers. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "spring.main.allow-bean-definition-overriding=true",
        "management.server.port=0",
        "management.endpoints.web.exposure.include=health,metrics"
    })
class ServletRefusedRequestsIT extends BaseRefusedRequestsIT {

  static final Issuers ISSUERS = Issuers.create("s-refused");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  /** A customizer that leaves the resource server alone takes nothing away from the count. */
  @TestConfiguration(proxyBeanMethods = false)
  static class Unrelated {

    @Bean
    Customizer<HttpSecurity> referrerPolicy() {
      return http -> http.headers(headers -> headers.referrerPolicy(Customizer.withDefaults()));
    }
  }

  static Stream<Cell> cells() {
    return Stream.concat(RefusedRequestCells.twoIssuers(),
        Stream.of(RefusedRequestCells.boundToAKey(401, RefusedRequestCells.OTHER)));
  }

  @Override
  Issuers issuers() {
    return ISSUERS;
  }

  @Override
  List<String> configuredNames() {
    return List.of(RefusedRequestCells.FIRST, RefusedRequestCells.SECOND);
  }

  @Override
  String contextPath() {
    return "/opentmf/commons";
  }
}
