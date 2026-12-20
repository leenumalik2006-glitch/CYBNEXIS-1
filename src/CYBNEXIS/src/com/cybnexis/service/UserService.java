package com.cybnexis.service;

import com.cybnexis.admin.AuditLogger;
import com.cybnexis.model.User;
import com.cybnexis.model.enums.Role;
import com.cybnexis.repository.UserRepository;
import com.cybnexis.repository.UserStore;
import com.cybnexis.util.HashUtil;

import java.sql.SQLException;
import java.util.List;
import java.util.regex.Pattern;

public class UserService {

    @FunctionalInterface
    public interface AuditWriter {
        void log(User user, String action, String targetType, String targetId, String detail)
                throws SQLException;
    }

    private static final int MIN_PASSWORD_LENGTH = 12;
    private static final int MAX_PASSWORD_LENGTH = 128;
    private static final Pattern USERNAME_PATTERN = Pattern.compile("[A-Za-z0-9._-]{3,50}");

    private final UserStore repo;
    private final AuditWriter auditLogger;

    public UserService(UserRepository repo, AuditLogger auditLogger) {
        this(repo, auditLogger::log);
    }

    public UserService(UserStore repo, AuditWriter auditLogger) {
        this.repo = repo;
        this.auditLogger = auditLogger;
    }

    /** Authenticate a user, upgrading compatible legacy password hashes after successful verification. */
    public User authenticate(String username, String password) throws SQLException {
        if (password == null) return null;
        char[] chars = password.toCharArray();
        try {
            return authenticate(username, chars);
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }

    public User authenticate(String username, char[] password) throws SQLException {
        if (username == null || password == null) return null;
        User user = repo.findByUsername(username.trim());
        if (user == null) return null;

        boolean verified;
        if (HashUtil.isPbkdf2Format(user.getPasswordHash())) {
            verified = HashUtil.verifyPassword(password, user.getSalt(), user.getPasswordHash());
        } else {
            verified = HashUtil.verifyLegacyPasswordForMigration(
                    password, user.getSalt(), user.getPasswordHash());
        }
        if (!verified) return null;

        if (requiresCredentialChange(user, password)) return user;

        if (HashUtil.needsPasswordUpgrade(user.getPasswordHash())) {
            String previousHash = user.getPasswordHash();
            String previousSalt = user.getSalt();
            String replacementHash = HashUtil.hashPassword(password);
            if (!repo.updatePasswordIfMatches(user.getId(), previousHash, previousSalt,
                    replacementHash, "")) {
                throw new SQLException(
                        "The account password changed during authentication. Sign in again.");
            }
            user.setPasswordHash(replacementHash);
            user.setSalt("");
        }
        repo.updateLastLogin(user.getId());
        auditLogger.log(user, "LOGIN", "USER", String.valueOf(user.getId()), "Successful login");
        return user;
    }

    public boolean requiresCredentialChange(User user, char[] password) {
        return user != null
                && password != null
                && !HashUtil.isPbkdf2Format(user.getPasswordHash());
    }

    public User createInitialAdmin(String username, char[] password, String fullName) throws SQLException {
        if (repo.countUsers() != 0) {
            throw new IllegalStateException("Initial administrator setup is only available before the first user exists.");
        }
        validateUsername(username);
        validatePassword(password);

        User admin = new User();
        admin.setUsername(username.trim());
        admin.setPasswordHash(HashUtil.hashPassword(password));
        admin.setSalt("");
        admin.setRole(Role.ADMIN);
        admin.setFullName(fullName == null || fullName.isBlank() ? "System Administrator" : fullName.trim());
        admin.setActive(true);
        repo.createInitialAdmin(admin);
        auditLogger.log(admin, "INITIAL_ADMIN_CREATED", "USER", String.valueOf(admin.getId()),
                "Initial administrator account created");
        return admin;
    }

    public void changeOwnPassword(User user, char[] currentPassword, char[] newPassword) throws SQLException {
        validatePassword(newPassword);
        User current = user == null ? null : repo.findById(user.getId());
        boolean currentPasswordVerified = current != null
                && HashUtil.isPbkdf2Format(current.getPasswordHash())
                && HashUtil.verifyPassword(
                        currentPassword, current.getSalt(), current.getPasswordHash());
        if (!currentPasswordVerified && current != null) {
            currentPasswordVerified = HashUtil.verifyLegacyPasswordForMigration(
                    currentPassword, current.getSalt(), current.getPasswordHash());
        }
        if (current == null || !current.isActive() || !currentPasswordVerified) {
            throw new IllegalArgumentException("The current password is incorrect.");
        }
        String previousHash = current.getPasswordHash();
        String previousSalt = current.getSalt();
        String replacementHash = HashUtil.hashPassword(newPassword);
        if (!repo.updatePasswordIfMatches(current.getId(), previousHash, previousSalt,
                replacementHash, "")) {
            throw new IllegalStateException(
                    "The account password changed concurrently. Retry the password change.");
        }
        current.setPasswordHash(replacementHash);
        current.setSalt("");
        repo.updateLastLogin(current.getId());
        auditLogger.log(current, "CHANGE_INITIAL_ADMIN_PASSWORD", "USER",
                String.valueOf(current.getId()), "Initial administrator password changed");
        user.setPasswordHash(current.getPasswordHash());
        user.setSalt(current.getSalt());
    }

    public User createUser(String username, String password, Role role,
                           String fullName, String email, User performer) throws SQLException {
        if (password == null) throw new IllegalArgumentException("Password is required.");
        char[] chars = password.toCharArray();
        try {
            return createUser(username, chars, role, fullName, email, performer);
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }

    public User createUser(String username, char[] password, Role role,
                           String fullName, String email, User performer) throws SQLException {
        User authorizedPerformer = requireAdministrator(performer);
        validateUsername(username);
        validatePassword(password);
        if (role == null) throw new IllegalArgumentException("A user role is required.");
        if (repo.usernameExists(username.trim()))
            throw new IllegalArgumentException("Username already exists.");

        User user = new User();
        user.setUsername(username.trim());
        user.setPasswordHash(HashUtil.hashPassword(password));
        user.setSalt("");
        user.setRole(role);
        user.setFullName(fullName);
        user.setEmail(email);
        user.setActive(true);
        repo.save(user);

        auditLogger.log(authorizedPerformer, "CREATE_USER", "USER", String.valueOf(user.getId()),
                "Created user: " + user.getUsername() + " (" + role + ")");
        return user;
    }

    public void changePassword(int userId, String newPassword, User performer) throws SQLException {
        if (newPassword == null) throw new IllegalArgumentException("Password is required.");
        char[] chars = newPassword.toCharArray();
        try {
            changePassword(userId, chars, performer);
        } finally {
            java.util.Arrays.fill(chars, '\0');
        }
    }

    public void changePassword(int userId, char[] newPassword, User performer) throws SQLException {
        User authorizedPerformer = requireAdministrator(performer);
        validatePassword(newPassword);
        User target = repo.findById(userId);
        if (target == null) throw new IllegalArgumentException("User does not exist.");
        String previousHash = target.getPasswordHash();
        String previousSalt = target.getSalt();
        if (!repo.updatePasswordIfMatches(userId, previousHash, previousSalt,
                HashUtil.hashPassword(newPassword), "")) {
            throw new IllegalStateException(
                    "The account password changed concurrently. Retry the password change.");
        }
        auditLogger.log(authorizedPerformer, "CHANGE_PASSWORD", "USER", String.valueOf(userId),
                "Password changed by administrator");
    }

    public void setActive(int userId, boolean active, User performer) throws SQLException {
        User authorizedPerformer = requireAdministrator(performer);
        User target = repo.findById(userId);
        if (target == null) throw new IllegalArgumentException("User does not exist.");
        if (!active && target.getId() == authorizedPerformer.getId()) {
            throw new IllegalArgumentException("Administrators cannot disable their own account.");
        }
        if (!active && target.isAdmin() && repo.countActiveAdministrators() <= 1) {
            throw new IllegalStateException("The last active administrator cannot be disabled.");
        }
        target.setActive(active);
        repo.update(target);
        auditLogger.log(authorizedPerformer, active ? "ENABLE_USER" : "DISABLE_USER",
                "USER", String.valueOf(userId),
                "User " + target.getUsername() + " " + (active ? "enabled" : "disabled"));
    }

    public List<User> getAll(User performer) throws SQLException {
        requireAdministrator(performer);
        return repo.findAll();
    }

    public User getById(int id, User performer) throws SQLException {
        requireAdministrator(performer);
        return repo.findById(id);
    }

    private User requireAdministrator(User performer) throws SQLException {
        if (performer == null) throw new SecurityException("Administrator authorization is required.");
        User current = repo.findById(performer.getId());
        RoleAuthorization.requireAdministrator(current);
        return current;
    }

    private static void validateUsername(String username) {
        if (username == null || !USERNAME_PATTERN.matcher(username.trim()).matches()) {
            throw new IllegalArgumentException("Username must be 3-50 characters using letters, digits, dot, underscore, or hyphen.");
        }
    }

    private static void validatePassword(char[] password) {
        if (password == null || password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
            throw new IllegalArgumentException("Password must be between 12 and 128 characters.");
        }
    }
}
