package net.englandtechnologies.vaultapi.admin;

import net.englandtechnologies.vaultapi.admin.AdminDtos.AccessEntry;
import net.englandtechnologies.vaultapi.admin.AdminDtos.AdminContact;
import net.englandtechnologies.vaultapi.admin.AdminDtos.Message;
import net.englandtechnologies.vaultapi.admin.AdminDtos.TemplateRef;
import net.englandtechnologies.vaultapi.admin.AdminDtos.UserSummary;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Database access for the administration features. All SQL is parameterized and all timestamps
 * come from the application in UTC.
 */
@Repository
public class AdminRepository {

    private static final String ROLE_SQL =
            "CASE WHEN so.user_id IS NOT NULL THEN 'SUPERADMIN' "
                    + "WHEN EXISTS (SELECT 1 FROM user_templates ut JOIN attribute_templates t ON t.id = ut.template_id "
                    + "WHERE ut.user_id = u.id AND t.name = 'admin') THEN 'ADMIN' ELSE 'USER' END";

    private final JdbcClient jdbc;
    private final TransactionTemplate tx;

    public AdminRepository(JdbcClient jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    // ------------------------------------------------------------------ users

    public List<UserSummary> listUsers() {
        return jdbc.sql("SELECT u.id, u.username, u.display_name, u.status, u.last_login_at, u.mfa_required, u.auth_scheme, " + ROLE_SQL + " AS role, "
                        + "(EXISTS(SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) "
                        + "OR EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id = u.id)) AS has_mfa "
                        + "FROM users u LEFT JOIN system_owner so ON so.user_id = u.id ORDER BY u.username")
                .query((rs, n) -> {
                    LocalDateTime last = rs.getObject("last_login_at", LocalDateTime.class);
                    return new UserSummary(rs.getString("id"), rs.getString("username"), rs.getString("display_name"),
                            rs.getString("role"), rs.getString("status"),
                            last == null ? null : last.toInstant(ZoneOffset.UTC).toEpochMilli(),
                            rs.getBoolean("mfa_required"), rs.getBoolean("has_mfa"), rs.getString("auth_scheme"));
                }).list();
    }

    public Optional<UserSummary> findUser(String id) {
        return jdbc.sql("SELECT u.id, u.username, u.display_name, u.status, u.last_login_at, u.mfa_required, u.auth_scheme, " + ROLE_SQL + " AS role, "
                        + "(EXISTS(SELECT 1 FROM user_totp t WHERE t.user_id = u.id AND t.confirmed_at IS NOT NULL) "
                        + "OR EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id = u.id)) AS has_mfa "
                        + "FROM users u LEFT JOIN system_owner so ON so.user_id = u.id WHERE u.id = ?")
                .param(id)
                .query((rs, n) -> {
                    LocalDateTime last = rs.getObject("last_login_at", LocalDateTime.class);
                    return new UserSummary(rs.getString("id"), rs.getString("username"), rs.getString("display_name"),
                            rs.getString("role"), rs.getString("status"),
                            last == null ? null : last.toInstant(ZoneOffset.UTC).toEpochMilli(),
                            rs.getBoolean("mfa_required"), rs.getBoolean("has_mfa"), rs.getString("auth_scheme"));
                }).optional();
    }

    public void setMfaRequired(String userId, boolean required, LocalDateTime now) {
        jdbc.sql("UPDATE users SET mfa_required = ?, updated_at = ? WHERE id = ?").param(required).param(now).param(userId).update();
    }

    public void setStatus(String userId, String status, LocalDateTime now) {
        jdbc.sql("UPDATE users SET status = ?, updated_at = ? WHERE id = ?").param(status).param(now).param(userId).update();
        if ("DISABLED".equals(status)) {
            jdbc.sql("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
                    .param(now).param(userId).update();
        }
    }

    /**
     * Makes the account a standard user or an admin by replacing its template.
     */
    public void setRoleTemplate(String userId, String templateName, String grantedBy, LocalDateTime now) {
        tx.executeWithoutResult(s -> {
            Integer templateId = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ?")
                    .param(templateName).query(Integer.class).single();
            jdbc.sql("DELETE FROM user_templates WHERE user_id = ?").param(userId).update();
            jdbc.sql("INSERT INTO user_templates (user_id, template_id, granted_by, granted_at) VALUES (?, ?, ?, ?)")
                    .param(userId).param(templateId).param(grantedBy).param(now).update();
        });
    }

    public void deleteUser(String userId) {
        jdbc.sql("DELETE FROM users WHERE id = ?").param(userId).update();
    }

    /**
     * @throws DuplicateKeyException if the name is taken
     */
    public void renameUser(String userId, String newUsername, LocalDateTime now) {
        jdbc.sql("UPDATE users SET username = ?, updated_at = ? WHERE id = ?")
                .param(newUsername).param(now).param(userId).update();
    }

    // ------------------------------------------------------------------ access control

    public record AttributeDef(String key, String description, boolean custom) {
    }

    /**
     * @return the boolean subject attributes that the access screens manage
     */
    public List<AttributeDef> booleanAttributes() {
        return jdbc.sql("SELECT attr_key, description, is_custom FROM attribute_definitions "
                        + "WHERE applies_to = 'SUBJECT' AND value_type = 'BOOLEAN' ORDER BY attr_key")
                .query((rs, n) -> new AttributeDef(rs.getString(1), rs.getString(2), rs.getBoolean(3))).list();
    }

    public Set<String> templateGrants(String templateName) {
        return Set.copyOf(jdbc.sql("SELECT ta.attr_key FROM template_attributes ta "
                        + "JOIN attribute_templates t ON t.id = ta.template_id "
                        + "WHERE t.name = ? AND ta.attr_value = 'true'")
                .param(templateName).query(String.class).list());
    }

    /**
     * @return the keys the user's templates grant, across all of the user's templates
     */
    public Set<String> grantsFromUserTemplates(String userId) {
        return Set.copyOf(jdbc.sql("SELECT ta.attr_key FROM template_attributes ta "
                        + "JOIN user_templates ut ON ut.template_id = ta.template_id "
                        + "WHERE ut.user_id = ? AND ta.attr_value = 'true'")
                .param(userId).query(String.class).list());
    }

    public Set<String> personalGrants(String userId) {
        return Set.copyOf(jdbc.sql("SELECT attr_key FROM user_attributes WHERE user_id = ? AND attr_value = 'true'")
                .param(userId).query(String.class).list());
    }

    /**
     * @return the keys a personal row explicitly revokes for the user
     */
    public Set<String> personalRevocations(String userId) {
        return Set.copyOf(jdbc.sql("SELECT attr_key FROM user_attributes WHERE user_id = ? AND attr_value = 'false'")
                .param(userId).query(String.class).list());
    }

    /**
     * Replaces the user's personal overrides so that, together with the templates, the user ends up
     * with exactly {@code desired} among the managed attributes. Only the difference to the
     * templates is stored: a permission the templates give and the user should keep needs no row, one
     * the templates give and the user should lose is stored as a revocation, and one the templates do
     * not give and the user should have is stored as a grant.
     */
    public void replacePersonalOverrides(String userId, Set<String> desired, Set<String> managedKeys,
                                         Set<String> fromTemplates, String grantedBy, LocalDateTime now) {
        tx.executeWithoutResult(s -> {
            for (String key : managedKeys) {
                jdbc.sql("DELETE FROM user_attributes WHERE user_id = ? AND attr_key = ?")
                        .param(userId).param(key).update();
            }
            for (String key : managedKeys) {
                boolean wanted = desired.contains(key);
                boolean given = fromTemplates.contains(key);
                if (wanted == given) {
                    continue;
                }
                jdbc.sql("INSERT INTO user_attributes (user_id, attr_key, attr_value, granted_by, granted_at) "
                                + "VALUES (?, ?, ?, ?, ?)")
                        .param(userId).param(key).param(wanted ? "true" : "false").param(grantedBy).param(now).update();
            }
        });
    }

    // ------------------------------------------------------------------ custom permission sets (templates)

    public boolean templateExists(String name) {
        return jdbc.sql("SELECT COUNT(*) FROM attribute_templates WHERE name = ?").param(name)
                .query(Integer.class).single() > 0;
    }

    /**
     * @return every template name other than the two built-in ones, with whether the user has it
     */
    public List<TemplateRef> customTemplatesFor(String userId) {
        return jdbc.sql("SELECT t.name, EXISTS(SELECT 1 FROM user_templates ut WHERE ut.user_id = ? AND ut.template_id = t.id) "
                        + "FROM attribute_templates t WHERE t.name NOT IN ('user', 'admin') ORDER BY t.name")
                .param(userId)
                .query((rs, n) -> new TemplateRef(rs.getString(1), rs.getBoolean(2))).list();
    }

    public List<String> customTemplateNames() {
        return jdbc.sql("SELECT name FROM attribute_templates WHERE name NOT IN ('user', 'admin') ORDER BY name")
                .query(String.class).list();
    }

    public boolean templateNameTakenIgnoringCase(String name) {
        return jdbc.sql("SELECT COUNT(*) FROM attribute_templates WHERE LOWER(name) = LOWER(?)").param(name)
                .query(Integer.class).single() > 0;
    }

    /**
     * @throws net.englandtechnologies.vaultapi.web.ApiException template_exists if the name is taken
     */
    public void createTemplate(String name, Set<String> grants) {
        try {
            tx.executeWithoutResult(s -> {
                jdbc.sql("INSERT INTO attribute_templates (name, description) VALUES (?, 'Custom permission set')")
                        .param(name).update();
                Integer id = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ?").param(name)
                        .query(Integer.class).single();
                for (String key : grants) {
                    jdbc.sql("INSERT INTO template_attributes (template_id, attr_key, attr_value) VALUES (?, ?, 'true')")
                            .param(id).param(key).update();
                }
            });
        } catch (DuplicateKeyException e) {
            throw net.englandtechnologies.vaultapi.web.ApiException.templateExists();
        }
    }

    /**
     * Deletes a custom permission set and removes it from every user. The built-in sets are never deleted.
     *
     * @return false if there is no custom set with that name
     */
    public boolean deleteCustomTemplate(String name) {
        Boolean deleted = tx.execute(s -> {
            Integer id = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ? AND name NOT IN ('user', 'admin')")
                    .param(name).query(Integer.class).optional().orElse(null);
            if (id == null) {
                return false;
            }
            jdbc.sql("DELETE FROM user_templates WHERE template_id = ?").param(id).update();
            jdbc.sql("DELETE FROM attribute_templates WHERE id = ?").param(id).update();
            return true;
        });
        return Boolean.TRUE.equals(deleted);
    }

    /**
     * Sets which custom permission sets the user has. The user's built-in template (which decides
     * their role) is never touched.
     */
    public void setUserCustomTemplates(String userId, Set<String> names, String grantedBy, LocalDateTime now) {
        tx.executeWithoutResult(s -> {
            jdbc.sql("DELETE FROM user_templates WHERE user_id = ? AND template_id IN "
                            + "(SELECT id FROM attribute_templates WHERE name NOT IN ('user', 'admin'))")
                    .param(userId).update();
            for (String name : names) {
                Integer id = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ? AND name NOT IN ('user', 'admin')")
                        .param(name).query(Integer.class).single();
                jdbc.sql("INSERT INTO user_templates (user_id, template_id, granted_by, granted_at) VALUES (?, ?, ?, ?)")
                        .param(userId).param(id).param(grantedBy).param(now).update();
            }
        });
    }

    public void replaceTemplateGrants(String templateName, Set<String> keys, Set<String> managedKeys) {
        tx.executeWithoutResult(s -> {
            Integer templateId = jdbc.sql("SELECT id FROM attribute_templates WHERE name = ?")
                    .param(templateName).query(Integer.class).single();
            for (String key : managedKeys) {
                jdbc.sql("DELETE FROM template_attributes WHERE template_id = ? AND attr_key = ?")
                        .param(templateId).param(key).update();
            }
            for (String key : keys) {
                jdbc.sql("INSERT INTO template_attributes (template_id, attr_key, attr_value) VALUES (?, ?, 'true')")
                        .param(templateId).param(key).update();
            }
        });
    }

    public static List<AccessEntry> entries(List<AttributeDef> defs, Set<String> granted, Set<String> fromTemplate) {
        List<AccessEntry> result = new ArrayList<>();
        for (AttributeDef d : defs) {
            result.add(new AccessEntry(d.key(), d.description(), granted.contains(d.key()),
                    fromTemplate.contains(d.key()), d.custom()));
        }
        return result;
    }

    // ------------------------------------------------------------------ custom permissions

    public int customPermissionCount() {
        return jdbc.sql("SELECT COUNT(*) FROM attribute_definitions WHERE is_custom = 1").query(Integer.class).single();
    }

    /**
     * Creates a permission: a boolean subject attribute {@code can.<action>} and an ALLOW policy for
     * {@code <action>} that applies to everyone who has the attribute set to true.
     *
     * @throws ApiException permission_exists if the attribute, policy name or action already exists
     */
    public void createCustomPermission(String action, String description, LocalDateTime now) {
        String key = "can." + action;
        try {
            tx.executeWithoutResult(s -> {
                jdbc.sql("INSERT INTO attribute_definitions (attr_key, applies_to, value_type, multi_valued, description, is_custom) "
                                + "VALUES (?, 'SUBJECT', 'BOOLEAN', 0, ?, 1)")
                        .param(key).param(description).update();
                Integer clash = jdbc.sql("SELECT COUNT(*) FROM policies WHERE action = ?").param(action)
                        .query(Integer.class).single();
                if (clash > 0) {
                    throw new DuplicateKeyException("action in use");
                }
                jdbc.sql("INSERT INTO policies (name, description, action, effect, enabled, created_at, updated_at) "
                                + "VALUES (?, ?, ?, 'ALLOW', 1, ?, ?)")
                        .param("allow " + action).param(description).param(action).param(now).param(now).update();
                Integer policyId = jdbc.sql("SELECT id FROM policies WHERE name = ?").param("allow " + action)
                        .query(Integer.class).single();
                jdbc.sql("INSERT INTO policy_conditions (policy_id, scope, attr_key, operator, value_kind, attr_value) "
                                + "VALUES (?, 'SUBJECT', ?, 'EQ', 'LITERAL', 'true')")
                        .param(policyId).param(key).update();
            });
        } catch (DuplicateKeyException e) {
            throw net.englandtechnologies.vaultapi.web.ApiException.permissionExists();
        }
    }

    /**
     * Deletes a custom permission with everything that refers to it: grants on templates and users,
     * its policy and the policy's condition. Built-in permissions are never deleted.
     *
     * @return false if there is no custom permission with that action
     */
    public boolean deleteCustomPermission(String action) {
        String key = "can." + action;
        Boolean deleted = tx.execute(s -> {
            Integer custom = jdbc.sql("SELECT COUNT(*) FROM attribute_definitions WHERE attr_key = ? AND is_custom = 1")
                    .param(key).query(Integer.class).single();
            if (custom == 0) {
                return false;
            }
            jdbc.sql("DELETE FROM policies WHERE name = ? AND action = ?").param("allow " + action).param(action).update();
            jdbc.sql("DELETE FROM user_attributes WHERE attr_key = ?").param(key).update();
            jdbc.sql("DELETE FROM template_attributes WHERE attr_key = ?").param(key).update();
            jdbc.sql("DELETE FROM attribute_definitions WHERE attr_key = ? AND is_custom = 1").param(key).update();
            return true;
        });
        return Boolean.TRUE.equals(deleted);
    }

    // ------------------------------------------------------------------ messages

    public List<AdminContact> admins() {
        return jdbc.sql("SELECT u.id, u.username, u.display_name FROM users u LEFT JOIN system_owner so ON so.user_id = u.id "
                        + "WHERE u.status = 'ACTIVE' AND (so.user_id IS NOT NULL OR EXISTS (SELECT 1 FROM user_templates ut "
                        + "JOIN attribute_templates t ON t.id = ut.template_id WHERE ut.user_id = u.id AND t.name = 'admin')) "
                        + "ORDER BY u.username")
                .query((rs, n) -> new AdminContact(rs.getString(1), rs.getString(2), rs.getString(3))).list();
    }

    public void addMessage(String recipientId, String senderId, String body, LocalDateTime now) {
        jdbc.sql("INSERT INTO messages (recipient_id, sender_id, body, created_at) VALUES (?, ?, ?, ?)")
                .param(recipientId)
                .param(senderId == null ? new org.springframework.jdbc.core.SqlParameterValue(java.sql.Types.VARCHAR, null) : senderId)
                .param(body).param(now).update();
    }

    /**
     * Returns the user's unread messages and marks them read, in one transaction.
     */
    public List<Message> takeUnreadMessages(String userId, LocalDateTime now) {
        List<Message> result = tx.execute(s -> {
            List<Message> messages = jdbc.sql("SELECT id, body, created_at FROM messages "
                            + "WHERE recipient_id = ? AND read_at IS NULL ORDER BY id FOR UPDATE")
                    .param(userId)
                    .query((rs, n) -> new Message(rs.getLong(1), rs.getString(2),
                            rs.getObject(3, LocalDateTime.class).toInstant(ZoneOffset.UTC).toEpochMilli()))
                    .list();
            if (!messages.isEmpty()) {
                jdbc.sql("UPDATE messages SET read_at = ? WHERE recipient_id = ? AND read_at IS NULL")
                        .param(now).param(userId).update();
            }
            return messages;
        });
        return result == null ? List.of() : result;
    }
}
