package com.cybnexis.config;

import com.cybnexis.model.User;
import com.cybnexis.model.enums.Role;

/**
 * Holds the currently logged-in user for the session.
 * Singleton. Checked by services before performing privileged operations.
 */
public class AppSession {

    private static AppSession instance;
    private User currentUser;

    private AppSession() {}

    public static synchronized AppSession getInstance() {
        if (instance == null) instance = new AppSession();
        return instance;
    }

    public void login(User user) { this.currentUser = user; }
    public void logout()         { this.currentUser = null; }

    public User getCurrentUser() { return currentUser; }
    public boolean isLoggedIn()  { return currentUser != null; }
    public boolean isAdmin()     { return currentUser != null && currentUser.isActive() && currentUser.getRole() == Role.ADMIN; }
    public boolean isAnalyst()   { return currentUser != null && currentUser.isActive(); }
}
