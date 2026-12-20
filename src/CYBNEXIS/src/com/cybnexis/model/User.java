package com.cybnexis.model;

import com.cybnexis.model.enums.Role;
import java.time.LocalDateTime;

public class User {
    private int id;
    private String username;
    private String passwordHash;
    private String salt;
    private Role role;
    private String fullName;
    private String email;
    private boolean active;
    private LocalDateTime createdAt;
    private LocalDateTime lastLogin;

    public User() {
        this.active    = true;
        this.role      = Role.ANALYST;
        this.createdAt = LocalDateTime.now();
    }

    // ── Getters & Setters ─────────────────────────────────────
    public int getId()                          { return id; }
    public void setId(int id)                   { this.id = id; }

    public String getUsername()                 { return username; }
    public void setUsername(String v)           { this.username = v; }

    public String getPasswordHash()             { return passwordHash; }
    public void setPasswordHash(String v)       { this.passwordHash = v; }

    public String getSalt()                     { return salt; }
    public void setSalt(String v)               { this.salt = v; }

    public Role getRole()                       { return role; }
    public void setRole(Role v)                 { this.role = v; }

    public String getFullName()                 { return fullName; }
    public void setFullName(String v)           { this.fullName = v; }

    public String getEmail()                    { return email; }
    public void setEmail(String v)              { this.email = v; }

    public boolean isActive()                   { return active; }
    public void setActive(boolean v)            { this.active = v; }

    public LocalDateTime getCreatedAt()         { return createdAt; }
    public void setCreatedAt(LocalDateTime v)   { this.createdAt = v; }

    public LocalDateTime getLastLogin()         { return lastLogin; }
    public void setLastLogin(LocalDateTime v)   { this.lastLogin = v; }

    public boolean isAdmin() { return role == Role.ADMIN; }

    @Override
    public String toString() {
        return username + " (" + role + ")";
    }
}
