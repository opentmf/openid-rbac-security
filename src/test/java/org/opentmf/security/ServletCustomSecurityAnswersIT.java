package org.opentmf.security;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.opentmf.security.RefusedRequestCells.Issuers;
import org.opentmf.security.util.TestIssuer;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The answers of an application's own entry point and denied handler, servlet. */
@SpringBootTest(
    webEnvironment = WebEnvironment.RANDOM_PORT,
    properties = {
        "spring.main.web-application-type=servlet",
        "spring.main.allow-bean-definition-overriding=true"
    })
class ServletCustomSecurityAnswersIT extends BaseSecurityAnswersIT {

  static final Issuers ISSUERS = issuers("s-answers-custom");

  @DynamicPropertySource
  static void configure(DynamicPropertyRegistry registry) {
    RefusedRequestCells.trustTwo(registry, ISSUERS);
    RefusedRequestCells.rules(registry);
  }

  /** Handlers that write everything they are given, so that a changed exception shows. */
  @TestConfiguration(proxyBeanMethods = false)
  static class Handlers {

    @Bean
    AuthenticationEntryPoint entryPoint() {
      return (request, response, exception) -> write(response, 401, exception);
    }

    @Bean
    AccessDeniedHandler deniedHandler() {
      return (request, response, exception) -> write(response, 403, exception);
    }

    private static void write(HttpServletResponse response, int status, Exception exception)
        throws IOException {
      response.setStatus(status);
      response.setHeader("X-Handled-By", "application");
      response.setContentType("text/plain");
      for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
        response.getWriter().println(cause.getClass().getName() + ": " + cause.getMessage());
      }
    }
  }

  @Override
  TestIssuer issuer() {
    return ISSUERS.first();
  }

  @Override
  String recording() {
    return "servlet-custom.txt";
  }

  @Override
  String contextPath() {
    return "/opentmf/commons";
  }
}
