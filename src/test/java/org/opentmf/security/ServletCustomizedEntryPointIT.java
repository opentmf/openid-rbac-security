package org.opentmf.security;

import org.opentmf.security.RefusedRequestCells.Issuers;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** An entry point set through a {@code Customizer} bean, on the servlet stack. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "management.server.port=0",
        "management.endpoints.web.exposure.include=metrics"
    })
class ServletCustomizedEntryPointIT extends BaseCustomizedEntryPointIT {

  static final Issuers ISSUERS = Issuers.create("s-customized");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  @TestConfiguration(proxyBeanMethods = false)
  static class Customized {

    @Bean
    Customizer<OAuth2ResourceServerConfigurer<HttpSecurity>> resourceServer() {
      return oauth2 -> oauth2.authenticationEntryPoint((request, response, exception) -> {
        response.setHeader(MARK, "customizer");
        response.setStatus(401);
      });
    }
  }

  @Override
  Issuers issuers() {
    return ISSUERS;
  }

  @Override
  String contextPath() {
    return "/opentmf/commons";
  }
}
