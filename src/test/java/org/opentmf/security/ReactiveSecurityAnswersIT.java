package org.opentmf.security;

import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.TestIssuer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Spring Security's default answers on the reactive stack. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true"
    })
class ReactiveSecurityAnswersIT extends BaseSecurityAnswersIT {

  static final Issuers ISSUERS = issuers("r-answers");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  @Override
  TestIssuer issuer() {
    return ISSUERS.first();
  }

  @Override
  String recording() {
    return "reactive-default.txt";
  }

  @Override
  String contextPath() {
    return "";
  }
}
