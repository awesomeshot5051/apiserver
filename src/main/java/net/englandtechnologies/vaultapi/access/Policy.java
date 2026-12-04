package net.englandtechnologies.vaultapi.access;

import java.util.List;

/**
 * A row of the policies table together with its conditions (all must hold).
 */
record Policy(int id, String name, String action, Effect effect, List<Condition> conditions) {

    enum Effect {ALLOW, DENY}

    enum Scope {SUBJECT, RESOURCE, ENVIRONMENT}

    enum Operator {EQ, NEQ, IN, GTE, LTE, EXISTS}

    enum ValueKind {LITERAL, SUBJECT_ATTR, RESOURCE_ATTR}

    /**
     * @param scope     whose attribute is tested
     * @param attrKey   the attribute name
     * @param operator  the comparison
     * @param valueKind whether {@code value} is a literal or the name of another attribute
     * @param value     the literal, or the other attribute's name; for IN a comma-separated list
     */
    record Condition(Scope scope, String attrKey, Operator operator, ValueKind valueKind, String value) {
    }

    /**
     * Whether this policy can be decided from the user's own attributes alone.
     *
     * <p>This is the rule that decides which policies take part in the login hint
     * ({@code allowedActions}). A policy is pre-evaluable only if every condition looks at the
     * subject (the user) and compares against a literal or another subject attribute. A policy
     * with any RESOURCE or ENVIRONMENT condition, or one that compares against a resource
     * attribute (such as "owner of this file"), depends on the specific request and is left out
     * of the hint. It is still enforced, per request, by the server.</p>
     */
    boolean isPreEvaluable() {
        for (Condition c : conditions) {
            if (c.scope() != Scope.SUBJECT || c.valueKind() == ValueKind.RESOURCE_ATTR) {
                return false;
            }
        }
        return true;
    }
}
