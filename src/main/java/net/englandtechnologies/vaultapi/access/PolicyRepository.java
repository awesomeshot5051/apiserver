package net.englandtechnologies.vaultapi.access;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads the attribute and policy tables. Read-only, parameterized SQL.
 */
@Repository
class PolicyRepository {

    /**
     * @param valueType   BOOLEAN, INTEGER or STRING
     * @param multiValued whether an entity can hold several values for the attribute
     */
    record AttributeDefinition(String key, String valueType, boolean multiValued) {
    }

    private final JdbcClient jdbc;

    PolicyRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * Effective subject attributes: the user's template attributes together with the user's own
     * attribute rows, computed now. Templates are never copied into user_attributes, so a change
     * to a template applies to every user holding it immediately.
     *
     * <p>A user row with the value {@code false} on a boolean attribute is an explicit revocation:
     * it replaces whatever the templates grant for that attribute, so a SuperAdmin can take one
     * permission away from one user without touching the template. (A row with {@code true} adds
     * the permission, as before.)</p>
     */
    Map<String, Set<String>> effectiveSubjectAttributes(String userId) {
        Map<String, Set<String>> result = new HashMap<>();
        jdbc.sql("SELECT ta.attr_key AS k, ta.attr_value AS v FROM user_templates ut "
                        + "JOIN template_attributes ta ON ta.template_id = ut.template_id WHERE ut.user_id = ? "
                        + "UNION "
                        + "SELECT attr_key AS k, attr_value AS v FROM user_attributes WHERE user_id = ?")
                .param(userId)
                .param(userId)
                .query((rs, n) -> {
                    result.computeIfAbsent(rs.getString("k"), x -> new HashSet<>()).add(rs.getString("v"));
                    return null;
                })
                .list();
        jdbc.sql("SELECT ua.attr_key FROM user_attributes ua JOIN attribute_definitions d ON d.attr_key = ua.attr_key "
                        + "WHERE ua.user_id = ? AND ua.attr_value = 'false' AND d.value_type = 'BOOLEAN'")
                .param(userId)
                .query((rs, n) -> {
                    Set<String> revoked = new HashSet<>();
                    revoked.add("false");
                    result.put(rs.getString(1), revoked);
                    return null;
                })
                .list();
        return result;
    }

    Map<String, AttributeDefinition> attributeDefinitions() {
        Map<String, AttributeDefinition> defs = new HashMap<>();
        jdbc.sql("SELECT attr_key, value_type, multi_valued FROM attribute_definitions")
                .query((rs, n) -> {
                    defs.put(rs.getString("attr_key"), new AttributeDefinition(
                            rs.getString("attr_key"), rs.getString("value_type"), rs.getBoolean("multi_valued")));
                    return null;
                })
                .list();
        return defs;
    }

    /**
     * @return all enabled policies with their conditions
     */
    List<Policy> enabledPolicies() {
        Map<Integer, List<Policy.Condition>> conditions = new HashMap<>();
        jdbc.sql("SELECT c.policy_id, c.scope, c.attr_key, c.operator, c.value_kind, c.attr_value "
                        + "FROM policy_conditions c JOIN policies p ON p.id = c.policy_id WHERE p.enabled = 1 "
                        + "ORDER BY c.id")
                .query((rs, n) -> {
                    conditions.computeIfAbsent(rs.getInt("policy_id"), x -> new ArrayList<>()).add(
                            new Policy.Condition(
                                    Policy.Scope.valueOf(rs.getString("scope")),
                                    rs.getString("attr_key"),
                                    Policy.Operator.valueOf(rs.getString("operator")),
                                    Policy.ValueKind.valueOf(rs.getString("value_kind")),
                                    rs.getString("attr_value")));
                    return null;
                })
                .list();

        Map<Integer, Policy> policies = new LinkedHashMap<>();
        jdbc.sql("SELECT id, name, action, effect FROM policies WHERE enabled = 1 ORDER BY id")
                .query((rs, n) -> {
                    int id = rs.getInt("id");
                    policies.put(id, new Policy(id, rs.getString("name"), rs.getString("action"),
                            Policy.Effect.valueOf(rs.getString("effect")),
                            List.copyOf(conditions.getOrDefault(id, List.of()))));
                    return null;
                })
                .list();
        return new ArrayList<>(policies.values());
    }
}
