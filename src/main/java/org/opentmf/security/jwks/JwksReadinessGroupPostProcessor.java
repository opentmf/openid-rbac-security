package org.opentmf.security.jwks;

import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.support.MergedBeanDefinitionPostProcessor;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.actuate.endpoint.SecurityContext;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.springframework.boot.health.actuate.endpoint.AdditionalHealthEndpointPath;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroup;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroups;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroupsPostProcessor;
import org.springframework.boot.health.actuate.endpoint.HttpCodeStatusMapper;
import org.springframework.boot.health.actuate.endpoint.StatusAggregator;
import org.springframework.boot.health.contributor.Status;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;

/**
 * Makes the {@code jwks} contributor a member of the {@code readiness} health group, without
 * the adopter touching {@code management.endpoint.health.group.readiness.include}.
 *
 * <p>Independent of the order the beans are registered in. Boot calls this class as one of its
 * {@link HealthEndpointGroupsPostProcessor}s, and Spring Boot 4.2 rebuilds the membership of a
 * readiness group it finds, so {@code jwks} is lost again when Boot's own turn comes later.
 * Therefore the same step is repeated once Boot has finished with the groups. Boot does its work in
 * an ordinary bean post-processor, and Spring runs every {@link MergedBeanDefinitionPostProcessor}
 * after the ordinary ones; that place in the sequence is the only reason for the interface, the
 * merged bean definitions are not touched. The step changes nothing when {@code jwks} is already a
 * member.
 *
 * <p>When the readiness group exists it is wrapped and keeps its own aggregator, status mapper,
 * detail policy and additional path; only its membership widens. When it does not exist and
 * Kubernetes probes are enabled ({@code management.endpoint.health.probes.enabled}, Boot's
 * default), the group is created here with exactly the members Boot would give it plus
 * {@code jwks}. With probes disabled nothing is created; the contributor is still under
 * {@code /actuator/health}.
 *
 * @author Gokhan Demir
 */
@Order(Ordered.LOWEST_PRECEDENCE)
public class JwksReadinessGroupPostProcessor
    implements HealthEndpointGroupsPostProcessor, MergedBeanDefinitionPostProcessor {

  static final String READINESS = "readiness";
  static final String CONTRIBUTOR = "jwks";
  static final String READINESS_STATE = "readinessState";

  /** The contributor and, as the endpoint asks for them, its per-issuer components. */
  static boolean jwks(String name) {
    return CONTRIBUTOR.equals(name) || name.startsWith(CONTRIBUTOR + "/");
  }

  /**
   * Boot's default status codes, spelled out: Spring Boot 4.0 has no
   * {@code HttpCodeStatusMapper.getDefault()}, and 4.1 deprecates {@code DEFAULT} for removal.
   */
  private static final HttpCodeStatusMapper PROBE_STATUS_CODES = status ->
      Status.DOWN.equals(status) || Status.OUT_OF_SERVICE.equals(status)
          ? WebEndpointResponse.STATUS_SERVICE_UNAVAILABLE
          : WebEndpointResponse.STATUS_OK;

  private final boolean probesEnabled;

  public JwksReadinessGroupPostProcessor(Environment environment) {
    this.probesEnabled = !"false".equalsIgnoreCase(
        environment.getProperty("management.endpoint.health.probes.enabled"));
  }

  @Override
  public void postProcessMergedBeanDefinition(
      RootBeanDefinition beanDefinition, Class<?> beanType, String beanName) {
    // Nothing to do: see the class comment.
  }

  @Override
  public Object postProcessAfterInitialization(Object bean, String beanName) {
    return bean instanceof HealthEndpointGroups groups
        ? postProcessHealthEndpointGroups(groups)
        : bean;
  }

  @Override
  public HealthEndpointGroups postProcessHealthEndpointGroups(HealthEndpointGroups groups) {
    HealthEndpointGroup readiness = groups.get(READINESS);
    if (readiness != null && readiness.isMember(CONTRIBUTOR)) {
      return groups;
    }
    if (readiness == null && !probesEnabled) {
      return groups;
    }
    Map<String, HealthEndpointGroup> additional = new LinkedHashMap<>();
    for (String name : groups.getNames()) {
      HealthEndpointGroup group = groups.get(name);
      if (group != null && group != groups.getPrimary()) {
        additional.put(name, READINESS.equals(name) ? new WithJwks(group) : group);
      }
    }
    if (readiness == null) {
      additional.put(READINESS, new ProbeGroupWithJwks());
    }
    return HealthEndpointGroups.of(groups.getPrimary(), additional);
  }

  /** The readiness probe group as Boot creates it — status only — plus {@code jwks}. */
  private static final class ProbeGroupWithJwks implements HealthEndpointGroup {

    @Override
    public boolean isMember(String name) {
      return READINESS_STATE.equals(name) || jwks(name);
    }

    @Override
    public boolean showComponents(SecurityContext securityContext) {
      return false;
    }

    @Override
    public boolean showDetails(SecurityContext securityContext) {
      return false;
    }

    @Override
    public StatusAggregator getStatusAggregator() {
      return StatusAggregator.getDefault();
    }

    @Override
    public HttpCodeStatusMapper getHttpCodeStatusMapper() {
      return PROBE_STATUS_CODES;
    }

    @Override
    public AdditionalHealthEndpointPath getAdditionalPath() {
      return null;
    }
  }

  /** The readiness group as it was, plus {@code jwks}. */
  private record WithJwks(HealthEndpointGroup delegate) implements HealthEndpointGroup {

    @Override
    public boolean isMember(String name) {
      return jwks(name) || delegate.isMember(name);
    }

    @Override
    public boolean showComponents(SecurityContext securityContext) {
      return delegate.showComponents(securityContext);
    }

    @Override
    public boolean showDetails(SecurityContext securityContext) {
      return delegate.showDetails(securityContext);
    }

    @Override
    public StatusAggregator getStatusAggregator() {
      return delegate.getStatusAggregator();
    }

    @Override
    public HttpCodeStatusMapper getHttpCodeStatusMapper() {
      return delegate.getHttpCodeStatusMapper();
    }

    @Override
    public AdditionalHealthEndpointPath getAdditionalPath() {
      return delegate.getAdditionalPath();
    }
  }
}
