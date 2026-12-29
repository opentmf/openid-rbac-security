package org.opentmf.security;

import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.TestIssuer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** Spring Security's default answers on the servlet stack. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "spring.main.allow-bean-definition-overriding=true"
    })
class ServletSecurityAnswersIT extends BaseSecurityAnswersIT {

  static final Issuers ISSUERS = issuers("s-answers");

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
    return "servlet-default.txt";
  }

  @Override
  String contextPath() {
    return "/opentmf/commons";
  }
}
