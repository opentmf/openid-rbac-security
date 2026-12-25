package org.opentmf.security.jwks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroup;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroups;
import org.springframework.boot.health.contributor.Status;
import org.springframework.mock.env.MockEnvironment;

/**
 * The readiness group this library creates itself answers with Boot's default status codes. The
 * mapping is spelled out in the class, so each status is pinned here.
 */
class JwksReadinessGroupStatusCodesTest {

  @ParameterizedTest
  @CsvSource({
      "UP, 200",
      "UNKNOWN, 200",
      "SOMETHING_OF_THE_APPLICATION, 200",
      "DOWN, 503",
      "OUT_OF_SERVICE, 503"})
  void theCreatedGroup_answersWithBootsDefaultCode(String status, int code) {
    HealthEndpointGroups noReadinessYet =
        HealthEndpointGroups.of(mock(HealthEndpointGroup.class), Map.of());

    HealthEndpointGroup readiness = new JwksReadinessGroupPostProcessor(new MockEnvironment())
        .postProcessHealthEndpointGroups(noReadinessYet)
        .get("readiness");

    assertThat(readiness.getHttpCodeStatusMapper().getStatusCode(new Status(status)))
        .isEqualTo(code);
  }
}
