package com.cybnexis.repository;

import com.cybnexis.model.User;
import java.sql.SQLException;
import java.util.List;

public interface UserStore {
    int save(User user) throws SQLException;
    int createInitialAdmin(User user) throws SQLException;
    void update(User user) throws SQLException;
    void updatePassword(int userId, String hash, String salt) throws SQLException;
    boolean updatePasswordIfMatches(int userId, String expectedHash,
                                    String expectedSalt, String hash, String salt)
            throws SQLException;
    void updateLastLogin(int userId) throws SQLException;
    User findByUsername(String username) throws SQLException;
    User findById(int id) throws SQLException;
    List<User> findAll() throws SQLException;
    boolean usernameExists(String username) throws SQLException;
    int countUsers() throws SQLException;
    int countActiveAdministrators() throws SQLException;
}
