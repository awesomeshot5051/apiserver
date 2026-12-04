package net.englandtechnologies.vaultapi.access;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Evaluates the attribute-based access policies.
 *
 * <h2>The login hint</h2>
 * <p>{@link #allowedActions(String)} returns the list the client receives at login and on every
 * keepalive. <strong>It is a hint for the user interface and nothing more.</strong> It lets the
 * client hide buttons the user cannot use. The server must still evaluate the policies on every
 * request, and the client is never trusted to enforce anything.</p>
 *
 * <p><strong>Only policies that can be decided from the user alone are included.</strong> A
 * policy is pre-evaluable when every condition tests the subject (the user) against a literal or
 * another subject attribute. All 17 policies seeded in V2 are of this kind. A policy with a
 * RESOURCE or ENVIRONMENT condition, or one comparing against a resource attribute (for example
 * "owner of this file"), cannot be decided without a specific request, so it is excluded from the
 * hint. See {@link Policy#isPreEvaluable()}. When a policy is skipped for this reason the server
 * logs a warning once, so adding such a policy never changes the hint silently.</p>
 *
 * <h2>Rules</h2>
 * <ul>
 * <li>All conditions of a policy must hold (AND). A policy with no conditions applies to everyone.</li>
 * <li>For an action, a matching DENY policy overrides any ALLOW. With no matching ALLOW the
 * action is denied.</li>
 * <li>Effective subject attributes are the user's template attributes plus the user's own
 * attribute rows, computed at decision time.</li>
 * <li>Operators work on any of the user's values for an attribute (attributes can be
 * multi-valued). A missing attribute fails every operator, including NEQ, so an unset attribute
 * can never grant access. Values that do not parse (for example a non-number for GTE) also fail.
 * </li>
 * </ul>
 */
@Service
public class PolicyEngine {

    private static final Logger log = LoggerFactory.getLogger(PolicyEngine.class);

    private final PolicyRepository repository;
    private final Set<Integer> warnedPolicies = ConcurrentHashMap.newKeySet();

    PolicyEngine(PolicyRepository repository) {
        this.repository = repository;
    }

    /**
     * Computes the actions the user is allowed to perform, as far as can be known without a
     * specific request. See the class comment for what this list does and does not mean.
     *
     * @param userId the user's UUID as text
     * @return sorted action names such as {@code files.manage}
     */
    public List<String> allowedActions(String userId) {
        Map<String, Set<String>> subject = repository.effectiveSubjectAttributes(userId);
        Map<String, PolicyRepository.AttributeDefinition> definitions = repository.attributeDefinitions();

        Set<String> allowed = new HashSet<>();
        Set<String> denied = new HashSet<>();

        for (Policy policy : repository.enabledPolicies()) {
            if (!policy.isPreEvaluable()) {
                if (warnedPolicies.add(policy.id())) {
                    log.warn("Policy {} (id {}) has resource or environment conditions, so it is not part of the "
                            + "login allowedActions hint. It is still enforced per request.", policy.name(), policy.id());
                }
                continue;
            }
            if (!matches(policy, subject, definitions)) {
                continue;
            }
            if (policy.effect() == Policy.Effect.DENY) {
                denied.add(policy.action());
            } else {
                allowed.add(policy.action());
            }
        }

        allowed.removeAll(denied);
        return new ArrayList<>(new TreeSet<>(allowed));
    }

    private boolean matches(Policy policy, Map<String, Set<String>> subject,
                            Map<String, PolicyRepository.AttributeDefinition> definitions) {
        for (Policy.Condition condition : policy.conditions()) {
            if (!holds(condition, subject, definitions)) {
                return false;
            }
        }
        return true;
    }

    private boolean holds(Policy.Condition c, Map<String, Set<String>> subject,
                          Map<String, PolicyRepository.AttributeDefinition> definitions) {
        Set<String> values = subject.getOrDefault(c.attrKey(), Set.of());
        if (values.isEmpty()) {
            // Missing attribute: every operator fails, including NEQ and EXISTS.
            return false;
        }
        String type = definitions.containsKey(c.attrKey()) ? definitions.get(c.attrKey()).valueType() : "STRING";

        Set<String> expected;
        if (c.valueKind() == Policy.ValueKind.SUBJECT_ATTR) {
            expected = subject.getOrDefault(c.value() == null ? "" : c.value(), Set.of());
        } else if (c.value() == null) {
            expected = Set.of();
        } else if (c.operator() == Policy.Operator.IN) {
            Set<String> list = new HashSet<>();
            for (String part : c.value().split(",")) {
                list.add(part.trim());
            }
            expected = list;
        } else {
            expected = Set.of(c.value());
        }

        return switch (c.operator()) {
            case EXISTS -> true;
            case EQ, IN -> anyEqual(values, expected, type);
            case NEQ -> !expected.isEmpty() && !anyEqual(values, expected, type);
            case GTE -> anyCompare(values, expected, true);
            case LTE -> anyCompare(values, expected, false);
        };
    }

    private static boolean anyEqual(Set<String> values, Set<String> expected, String type) {
        for (String v : values) {
            for (String e : expected) {
                if (equalsTyped(v, e, type)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean equalsTyped(String a, String b, String type) {
        try {
            return switch (type) {
                case "BOOLEAN" -> parseBoolean(a) == parseBoolean(b);
                case "INTEGER" -> Long.parseLong(a.trim()) == Long.parseLong(b.trim());
                default -> a.equals(b);
            };
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean parseBoolean(String s) {
        String t = s.trim().toLowerCase(java.util.Locale.ROOT);
        return switch (t) {
            case "true", "1" -> true;
            case "false", "0" -> false;
            default -> throw new IllegalArgumentException("not a boolean");
        };
    }

    private static boolean anyCompare(Set<String> values, Set<String> expected, boolean greaterOrEqual) {
        for (String v : values) {
            for (String e : expected) {
                try {
                    long left = Long.parseLong(v.trim());
                    long right = Long.parseLong(e.trim());
                    if (greaterOrEqual ? left >= right : left <= right) {
                        return true;
                    }
                } catch (NumberFormatException ignored) {
                    // A value that is not a number never satisfies a numeric comparison.
                }
            }
        }
        return false;
    }
}
