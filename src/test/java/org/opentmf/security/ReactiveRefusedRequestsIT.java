package org.opentmf.security;

import java.util.List;
import java.util.stream.Stream;
import org.opentmf.security.RefusedRequestCells.Cell;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Refusals and accepted tokens on the reactive stack, with two trusted issuers. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true",
        "management.server.port=0",
        "management.endpoints.web.exposure.include=health,metrics"
    })
class ReactiveRefusedRequestsIT extends BaseRefusedRequestsIT {

  static final Issuers ISSUERS = Issuers.create("r-refused");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  static Stream<Cell> cells() {
    return Stream.concat(RefusedRequestCells.twoIssuers(),
        Stream.of(RefusedRequestCells.boundToAKey(200, null)));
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
    return "";
  }
}
