package org.opentmf.security.model;

/**
 * How many entries of a rule's {@code roles} or {@code scopes} list the caller must hold.
 *
 * <p>Set per section as the default for every rule of that section
 * ({@code opentmf.security.roles-match}, {@code opentmf.security.scopes-match} and their
 * {@code management} twins) and overridden on a single rule
 * ({@code secure-endpoints[].roles-match}, {@code secure-endpoints[].scopes-match}). The two
 * lists of a rule are matched independently, each by its own setting, and a rule that names both
 * requires both.
 */
public enum Match {

  /**
   * One entry of the list is enough. The built-in default, and what every rule did before
   * {@code roles-match} existed.
   */
  ANY,

  /**
   * Every entry of the list is required.
   */
  ALL
}
