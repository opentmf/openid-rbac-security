package org.opentmf.security.api.reactive;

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
import reactor.core.publisher.Mono;

/**
 * The reactive twin of {@code ScopedServletController}: endpoints that always answer {@code 200},
 * so that what a request returns depends on the access rules alone.
 */
@RestController
@ConditionalOnWebApplication(type = Type.REACTIVE)
public class ScopedReactiveController {

  @RequestMapping(
      path = "/scoped/{name}",
      method = {RequestMethod.GET, RequestMethod.POST, RequestMethod.DELETE})
  public Mono<String> scoped(@PathVariable String name) {
    return Mono.just(name);
  }

  /** The caller's authorities as the application sees them, sorted and comma-separated. */
  @GetMapping("/scoped/authorities")
  public Mono<String> authorities(Authentication authentication) {
    return Mono.just(authentication.getAuthorities().stream()
        .map(GrantedAuthority::getAuthority)
        .sorted()
        .collect(Collectors.joining(",")));
  }
}
