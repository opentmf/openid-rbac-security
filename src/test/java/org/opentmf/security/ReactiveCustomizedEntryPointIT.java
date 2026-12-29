package org.opentmf.security;

import org.opentmf.security.RefusedRequestCells.Issuers;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity.OAuth2ResourceServerSpec;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** An entry point set through a {@code Customizer} bean, on the reactive stack. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true",
        "management.server.port=0",
        "management.endpoints.web.exposure.include=metrics"
    })
class ReactiveCustomizedEntryPointIT extends BaseCustomizedEntryPointIT {

  static final Issuers ISSUERS = Issuers.create("r-customized");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  @TestConfiguration(proxyBeanMethods = false)
  static class Customized {

    @Bean
    Customizer<OAuth2ResourceServerSpec> resourceServer() {
      return oauth2 -> oauth2.authenticationEntryPoint((exchange, exception) -> {
        exchange.getResponse().getHeaders().set(MARK, "customizer");
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        return exchange.getResponse().setComplete();
      });
    }
  }

  @Override
  Issuers issuers() {
    return ISSUERS;
  }

  @Override
  String contextPath() {
    return "";
  }
}
