package org.opentmf.security;

import java.nio.charset.StandardCharsets;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.TestIssuer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.HttpStatusCode;
import org.springframework.security.web.server.ServerAuthenticationEntryPoint;
import org.springframework.security.web.server.authorization.ServerAccessDeniedHandler;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/** The answers of an application's own entry point and denied handler, reactive. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=reactive",
        "spring.main.allow-bean-definition-overriding=true"
    })
class ReactiveCustomSecurityAnswersIT extends BaseSecurityAnswersIT {

  static final Issuers ISSUERS = issuers("r-answers-custom");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  /** Handlers that write everything they are given, so that a changed exception shows. */
  @TestConfiguration(proxyBeanMethods = false)
  static class Handlers {

    @Bean
    ServerAuthenticationEntryPoint entryPoint() {
      return (exchange, exception) -> write(exchange, 401, exception);
    }

    @Bean
    ServerAccessDeniedHandler deniedHandler() {
      return (exchange, exception) -> write(exchange, 403, exception);
    }

    private static Mono<Void> write(ServerWebExchange exchange, int status, Exception exception) {
      StringBuilder body = new StringBuilder();
      for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
        body.append(cause.getClass().getName()).append(": ").append(cause.getMessage())
            .append('\n');
      }
      var response = exchange.getResponse();
      response.setStatusCode(HttpStatusCode.valueOf(status));
      response.getHeaders().set("X-Handled-By", "application");
      return response.writeWith(Mono.just(response.bufferFactory()
          .wrap(body.toString().getBytes(StandardCharsets.UTF_8))));
    }
  }

  @Override
  TestIssuer issuer() {
    return ISSUERS.first();
  }

  @Override
  String recording() {
    return "reactive-custom.txt";
  }

  @Override
  String contextPath() {
    return "";
  }
}
