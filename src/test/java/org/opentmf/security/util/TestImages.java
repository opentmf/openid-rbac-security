package org.opentmf.security.util;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import lombok.experimental.UtilityClass;
import org.testcontainers.images.PullPolicy;

@UtilityClass
public class TestImages {

  /**
   * Pinned Keycloak image for the container-based ITs. Matches the default of
   * testcontainers-keycloak 4.2.1 — pinned explicitly because the no-arg
   * {@code KeycloakContainer()} constructor is deprecated and its default image will change in a
   * future version.
   */
  private static final String KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.6";

  /**
   * A Keycloak container that uses the local image when there is one. Left to itself the module
   * pulls the tag again on every start once the image was built more than a day ago, which is
   * always, for a pinned tag.
   */
  public static KeycloakContainer keycloak() {
    return new KeycloakContainer(KEYCLOAK_IMAGE)
        .withImagePullPolicy(PullPolicy.defaultPolicy());
  }
}
