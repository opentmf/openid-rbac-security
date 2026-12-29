package org.opentmf.security;

import java.util.List;
import java.util.stream.Stream;
import org.opentmf.security.RefusedRequestCells.Cell;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Refusals and accepted tokens on the servlet stack in single-issuer mode. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "spring.main.allow-bean-definition-overriding=true",
        "management.server.port=0",
        "management.endpoints.web.exposure.include=health,metrics"
    })
class ServletRefusedRequestsSingleIssuerIT extends BaseRefusedRequestsIT {

  static final Issuers ISSUERS = Issuers.create("s-refused-single");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustOne(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  static Stream<Cell> cells() {
    return RefusedRequestCells.singleIssuer();
  }

  @Override
  Issuers issuers() {
    return ISSUERS;
  }

  @Override
  List<String> configuredNames() {
    return List.of(RefusedRequestCells.SINGLE);
  }

  @Override
  String contextPath() {
    return "/opentmf/commons";
  }
}
