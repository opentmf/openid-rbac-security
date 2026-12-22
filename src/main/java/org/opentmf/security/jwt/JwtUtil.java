package org.opentmf.security.jwt;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import lombok.experimental.UtilityClass;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * @author Gokhan Demir
 */
@UtilityClass
@Slf4j
public final class JwtUtil {

  @SuppressWarnings({"unchecked", "rawtypes"})
  public static List<String> extractNestedClaimValuesAsList(Jwt jwt, String claimName) {
    if (jwt == null || claimName == null || claimName.isBlank()) {
      return List.of();
    }

    String[] claimParts = claimName.split("\\.");
    Object deepClaim = jwt.getClaim(claimParts[0]);
    
    // Navigate through nested maps
    for (int i = 0, n = claimParts.length - 1; i < n; i++) {
      if (deepClaim == null) {
        log.warn("Claim name = {} claim part {} does not exist in JWT. ", claimName, i);
        return Collections.emptyList();
      }
      
      if (deepClaim instanceof Map map) {
        // Navigate to the next level
        deepClaim = map.get(claimParts[i + 1]);
      } else {
        // Can't navigate deeper if it's not a Map
        log.warn("Claim name = {} claim part {} is not a Map, cannot navigate to nested claim. Found type: {}",
            claimName, i, deepClaim.getClass().getSimpleName());
        return Collections.emptyList();
      }
    }
    
    // Now process the final claim value
    if (deepClaim == null) {
      log.warn("Claim name = {} does not exist in JWT. ", claimName);
      return Collections.emptyList();
    }
    
    if (deepClaim instanceof String s) {
      return Collections.singletonList(s);
    } else if (deepClaim instanceof Collection c) {
      return c.stream().filter(Objects::nonNull).map(Object::toString).toList();
    } else {
      log.warn("Unexpected class type {} for Claim name = {}. Expected String or Collection.",
          deepClaim.getClass().getSimpleName(), claimName);
      return Collections.emptyList();
    }
  }

  /**
   * Extracts a claim value from the JWT as a String, supporting nested claims using dot notation.
   * <p>
   * This method handles both simple claims (e.g., "email") and nested claims (e.g., "user.email").
   * If the claim value is not a String, it will be converted to a String using toString().
   * </p>
   *
   * @param jwt       the JWT token
   * @param claimName the name of the claim to extract (supports nested claims with dot notation)
   * @return the claim value as a String, or null if not found or empty
   */
  public static String extractClaimValueAsString(Jwt jwt, String claimName) {
    if (jwt == null || claimName == null || claimName.isEmpty()) {
      return null;
    }

    Object claim;
    try {
      claim = resolveClaim(jwt, claimName);
    } catch (Exception e) {
      log.debug("Failed to extract claim '{}' from JWT: {}", claimName, e.getMessage());
      return null;
    }
    return claim == null ? null : scalarToString(claim, claimName);
  }

  /**
   * Reads the scopes a token carries from the named claim, in the order the token lists them.
   *
   * <p>A string claim is the space-delimited list of RFC 6749 section 3.3 and is split on
   * whitespace; a collection claim holds one scope per element, which is not split further.
   * Scopes are compared as they are spelled: nothing is trimmed inside a scope, and nothing is
   * lower-cased. A token without the claim simply has no scopes; that is the normal shape of a
   * token an application obtained for itself from some providers, so it is not worth a warning.
   *
   * @param jwt the token, or {@code null}
   * @param claimName the claim to read, with dot notation for a nested claim, or {@code null}
   * @return the scopes, never {@code null}, not modifiable
   */
  public static Set<String> extractScopes(Jwt jwt, String claimName) {
    if (jwt == null || claimName == null || claimName.isBlank()) {
      return Set.of();
    }
    Object claim = resolveClaim(jwt, claimName);
    if (claim == null) {
      log.debug("Scope claim '{}' is not in the token; it carries no scopes.", claimName);
      return Set.of();
    }
    Set<String> scopes = new LinkedHashSet<>();
    if (claim instanceof String delimited) {
      Arrays.stream(delimited.split("\\s+"))
          .filter(scope -> !scope.isEmpty())
          .forEach(scopes::add);
    } else if (claim instanceof Collection<?> elements) {
      elements.stream()
          .filter(Objects::nonNull)
          .map(Object::toString)
          .filter(scope -> !scope.isBlank())
          .forEach(scopes::add);
    } else {
      log.warn("Scope claim '{}' of a token issued by '{}' is a {}, neither a string nor an"
              + " array: no scope was read, and every rule that names scopes refuses this token."
              + " Point scope-claim at the claim that lists the scopes.",
          claimName, jwt.getClaimAsString(JwtClaimNames.ISS), claim.getClass().getSimpleName());
    }
    return Collections.unmodifiableSet(scopes);
  }

  /** Resolves a claim, navigating nested maps when the name uses dot notation. */
  private static Object resolveClaim(Jwt jwt, String claimName) {
    if (!claimName.contains(".")) {
      return jwt.getClaim(claimName);
    }
    String[] parts = claimName.split("\\.");
    Object current = jwt.getClaim(parts[0]);
    for (int i = 1; i < parts.length && current != null; i++) {
      if (current instanceof Map<?, ?> map) {
        current = map.get(parts[i]);
      } else {
        return null;
      }
    }
    return current;
  }

  /** Converts a non-null scalar claim to String; rejects collections, arrays, and maps. */
  private static String scalarToString(Object claim, String claimName) {
    if (claim instanceof String string) {
      return string;
    }
    if (claim instanceof Collection<?> collection) {
      throw new IllegalStateException("Claim '" + claimName + "' resolved to a collection ("
          + collection.getClass().getSimpleName() + "), not a scalar.");
    }
    if (claim.getClass().isArray()) {
      throw new IllegalStateException("Claim '" + claimName + "' resolved to an array ("
          + claim.getClass().getSimpleName() + "), not a scalar.");
    }
    if (claim instanceof Map<?, ?>) {
      throw new IllegalStateException(
          "Claim '" + claimName + "' resolved to a Map, not a scalar.");
    }
    return claim.toString();
  }
}
