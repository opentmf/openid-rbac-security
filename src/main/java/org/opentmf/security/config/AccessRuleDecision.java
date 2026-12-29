package org.opentmf.security.config;

import lombok.Getter;
import lombok.experimental.Accessors;
import org.opentmf.security.metrics.RefusalReason;
import org.springframework.security.authorization.AuthorizationDecision;

/**
 * What {@link AccessRuleCheck} decided for one caller, with what the caller lacks when it is a
 * denial. It is for the count of refused requests only; the caller is told nothing of it.
 */
@Getter
@Accessors(fluent = true)
public final class AccessRuleDecision extends AuthorizationDecision {

  static final AccessRuleDecision GRANTED = new AccessRuleDecision(true, null);

  /** What the caller lacks, or {@code null} when the rule grants the request. */
  private final RefusalReason missing;

  private AccessRuleDecision(boolean granted, RefusalReason missing) {
    super(granted);
    this.missing = missing;
  }

  static AccessRuleDecision denied(RefusalReason missing) {
    return new AccessRuleDecision(false, missing);
  }
}
