package net.englandtechnologies.vaultapi.access;

import net.englandtechnologies.vaultapi.access.Policy.Condition;
import net.englandtechnologies.vaultapi.access.Policy.Effect;
import net.englandtechnologies.vaultapi.access.Policy.Operator;
import net.englandtechnologies.vaultapi.access.Policy.Scope;
import net.englandtechnologies.vaultapi.access.Policy.ValueKind;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The attribute based decision rules, against an in-memory repository: ALLOW grants, DENY always
 * wins, a missing attribute can never grant, and policies that depend on a specific resource stay
 * out of the login hint.
 */
class PolicyEngineTest {

    /** A repository that serves fixed data instead of querying a database. */
    private static final class FakeRepository extends PolicyRepository {
        final Map<String, Set<String>> subject = new HashMap<>();
        final Map<String, AttributeDefinition> definitions = new HashMap<>();
        List<Policy> policies = List.of();

        FakeRepository() {
            super(null);
        }

        @Override
        Map<String, Set<String>> effectiveSubjectAttributes(String userId) {
            return subject;
        }

        @Override
        Map<String, AttributeDefinition> attributeDefinitions() {
            return definitions;
        }

        @Override
        List<Policy> enabledPolicies() {
            return policies;
        }
    }

    private final FakeRepository repo = new FakeRepository();
    private final PolicyEngine engine = new PolicyEngine(repo);

    private static Policy allow(int id, String action, Condition... conditions) {
        return new Policy(id, "allow " + action, action, Effect.ALLOW, List.of(conditions));
    }

    private static Policy deny(int id, String action, Condition... conditions) {
        return new Policy(id, "deny " + action, action, Effect.DENY, List.of(conditions));
    }

    private static Condition isTrue(String attr) {
        return new Condition(Scope.SUBJECT, attr, Operator.EQ, ValueKind.LITERAL, "true");
    }

    private void define(String key, String type) {
        repo.definitions.put(key, new PolicyRepository.AttributeDefinition(key, type, false));
    }

    @Test
    void aMatchingAllowPolicyGrantsTheAction() {
        define("can.files", "BOOLEAN");
        repo.subject.put("can.files", Set.of("true"));
        repo.policies = List.of(allow(1, "files.manage", isTrue("can.files")));
        assertEquals(List.of("files.manage"), engine.allowedActions("u"));
    }

    @Test
    void aMissingAttributeNeverGrants() {
        define("can.files", "BOOLEAN");
        repo.policies = List.of(allow(1, "files.manage", isTrue("can.files")));
        assertEquals(List.of(), engine.allowedActions("u"));
    }

    @Test
    void anAttributeSetToFalseDoesNotGrant() {
        define("can.files", "BOOLEAN");
        repo.subject.put("can.files", Set.of("false"));
        repo.policies = List.of(allow(1, "files.manage", isTrue("can.files")));
        assertEquals(List.of(), engine.allowedActions("u"));
    }

    @Test
    void denyOverridesAllow() {
        define("can.files", "BOOLEAN");
        define("suspended", "BOOLEAN");
        repo.subject.put("can.files", Set.of("true"));
        repo.subject.put("suspended", Set.of("true"));
        repo.policies = List.of(allow(1, "files.manage", isTrue("can.files")), deny(2, "files.manage", isTrue("suspended")));
        assertEquals(List.of(), engine.allowedActions("u"));
    }

    @Test
    void everyConditionOfAPolicyMustHold() {
        define("a", "BOOLEAN");
        define("b", "BOOLEAN");
        repo.subject.put("a", Set.of("true"));
        repo.policies = List.of(allow(1, "x.do", isTrue("a"), isTrue("b")));
        assertEquals(List.of(), engine.allowedActions("u"));
        repo.subject.put("b", Set.of("true"));
        assertEquals(List.of("x.do"), engine.allowedActions("u"));
    }

    @Test
    void numericComparisonsAndListsWork() {
        define("level", "INTEGER");
        define("dept", "STRING");
        repo.subject.put("level", Set.of("7"));
        repo.subject.put("dept", Set.of("ops"));
        repo.policies = List.of(
                allow(1, "high", new Condition(Scope.SUBJECT, "level", Operator.GTE, ValueKind.LITERAL, "5")),
                allow(2, "low", new Condition(Scope.SUBJECT, "level", Operator.LTE, ValueKind.LITERAL, "5")),
                allow(3, "dept", new Condition(Scope.SUBJECT, "dept", Operator.IN, ValueKind.LITERAL, "dev, ops ,qa")),
                allow(4, "other", new Condition(Scope.SUBJECT, "dept", Operator.NEQ, ValueKind.LITERAL, "ops")));
        assertEquals(List.of("dept", "high"), engine.allowedActions("u"));
    }

    @Test
    void aNonNumericValueNeverSatisfiesANumericComparison() {
        define("level", "INTEGER");
        repo.subject.put("level", Set.of("banana"));
        repo.policies = List.of(allow(1, "high", new Condition(Scope.SUBJECT, "level", Operator.GTE, ValueKind.LITERAL, "5")));
        assertEquals(List.of(), engine.allowedActions("u"));
    }

    @Test
    void policiesThatDependOnAResourceStayOutOfTheLoginHint() {
        define("can.files", "BOOLEAN");
        repo.subject.put("can.files", Set.of("true"));
        repo.policies = List.of(
                allow(1, "files.open", isTrue("can.files"),
                        new Condition(Scope.RESOURCE, "owner", Operator.EQ, ValueKind.SUBJECT_ATTR, "uid")),
                allow(2, "files.list", isTrue("can.files")));
        assertEquals(List.of("files.list"), engine.allowedActions("u"));
    }

    @Test
    void theResultIsSortedAndWithoutDuplicates() {
        define("a", "BOOLEAN");
        repo.subject.put("a", Set.of("true"));
        repo.policies = List.of(allow(1, "zeta.go", isTrue("a")), allow(2, "alpha.go", isTrue("a")), allow(3, "alpha.go", isTrue("a")));
        assertEquals(List.of("alpha.go", "zeta.go"), engine.allowedActions("u"));
    }
}
