package org.opentmf.security.model;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A {@link SecureEndpoint} that can take effect as written: it names roles, scopes or both, every
 * scope is a single token, and a match setting has a list to apply to. Each failure is reported
 * on the property it concerns, with the rule's method and path in the message.
 */
@Documented
@Constraint(validatedBy = AccessRuleValidator.class)
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
public @interface ValidAccessRule {

  /** Never shown: the validator reports its own message for each failure. */
  String message() default "The access rule cannot take effect as written.";

  /** The validation groups, as the constraint contract requires. */
  Class<?>[] groups() default {};

  /** The payload, as the constraint contract requires. */
  Class<? extends Payload>[] payload() default {};
}
