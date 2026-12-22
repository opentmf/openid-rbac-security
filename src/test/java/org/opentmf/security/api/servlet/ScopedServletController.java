package org.opentmf.security.api.servlet;

import java.util.stream.Collectors;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication.Type;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoints that always answer {@code 200}, so that what a request to one of them returns
 * depends on the access rules alone. The scope tests give each name a rule of its own.
 */
@RestController
@ConditionalOnWebApplication(type = Type.SERVLET)
public class ScopedServletController {

  @RequestMapping(
      path = "/scoped/{name}",
      method = {RequestMethod.GET, RequestMethod.POST, RequestMethod.DELETE})
  public String scoped(@PathVariable String name) {
    return name;
  }

  /** The caller's authorities as the application sees them, sorted and comma-separated. */
  @GetMapping("/scoped/authorities")
  public String authorities(Authentication authentication) {
    return authentication.getAuthorities().stream()
        .map(GrantedAuthority::getAuthority)
        .sorted()
        .collect(Collectors.joining(","));
  }
}
