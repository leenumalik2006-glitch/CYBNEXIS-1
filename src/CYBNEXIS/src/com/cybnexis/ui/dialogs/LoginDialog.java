package com.cybnexis.ui.dialogs;

import com.cybnexis.config.AppSession;
import com.cybnexis.model.User;
import com.cybnexis.service.UserService;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.ui.util.UITheme;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.util.Arrays;

public class LoginDialog extends JDialog {

    private final UserService userService;
    private boolean authenticated;
    private JTextField usernameField;
    private JPasswordField passwordField;
    private JLabel errorLabel;
    private JButton loginButton;

    public LoginDialog(Frame owner, UserService userService) {
        super(owner, "CYBNEXIS — Login", true);
        this.userService = userService;
        buildUI();
        pack();
        setLocationRelativeTo(null);
        setResizable(false);
    }

    private void buildUI() {
        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(UITheme.BG_PRIMARY);
        root.setBorder(new EmptyBorder(30, 34, 30, 34));

        JPanel header = new JPanel(new GridLayout(0, 1, 0, 5));
        header.setBackground(UITheme.BG_PRIMARY);
        header.setBorder(new EmptyBorder(0, 0, UITheme.PAD_LG + 4, 0));
        JLabel logo = new JLabel("CYBNEXIS", SwingConstants.CENTER);
        logo.setIcon(UIIcons.of(UIIcons.Name.SHIELD, UITheme.ACCENT_CYAN, 30));
        logo.setIconTextGap(12);
        logo.setFont(new Font("Segoe UI", Font.BOLD, 30));
        logo.setForeground(UITheme.ACCENT_CYAN);
        JLabel sub = new JLabel("NETWORK DETECTION & RESPONSE", SwingConstants.CENTER);
        sub.setFont(UITheme.FONT_SMALL);
        sub.setForeground(UITheme.TEXT_SECONDARY);
        JLabel title = new JLabel("Sign In", SwingConstants.CENTER);
        title.setFont(UITheme.FONT_HEADING);
        title.setForeground(UITheme.TEXT_PRIMARY);
        JLabel context = new JLabel("Use your authorized CYBNEXIS account", SwingConstants.CENTER);
        context.setFont(UITheme.FONT_SMALL);
        context.setForeground(UITheme.TEXT_MUTED);
        header.add(logo);
        header.add(sub);
        header.add(title);
        header.add(context);

        JPanel form = new JPanel();
        form.setLayout(new BoxLayout(form, BoxLayout.Y_AXIS));
        form.setBackground(UITheme.BG_PRIMARY);
        form.add(fieldLabel("Username"));
        form.add(Box.createVerticalStrut(4));
        usernameField = styledTextField();
        usernameField.getAccessibleContext().setAccessibleName("Username");
        form.add(usernameField);
        form.add(Box.createVerticalStrut(UITheme.PAD_MD));
        form.add(fieldLabel("Password"));
        form.add(Box.createVerticalStrut(4));
        passwordField = new JPasswordField();
        styleTextField(passwordField);
        passwordField.getAccessibleContext().setAccessibleName("Password");
        form.add(passwordField);
        form.add(Box.createVerticalStrut(UITheme.PAD_MD));
        errorLabel = new JLabel(" ");
        errorLabel.setFont(UITheme.FONT_SMALL);
        errorLabel.setForeground(UITheme.SEV_CRITICAL);
        errorLabel.setAlignmentX(Component.CENTER_ALIGNMENT);
        form.add(errorLabel);
        form.add(Box.createVerticalStrut(UITheme.PAD_SM));
        loginButton = UITheme.primaryButton("Sign In");
        loginButton.setAlignmentX(Component.CENTER_ALIGNMENT);
        loginButton.setMaximumSize(new Dimension(300, 40));
        loginButton.addActionListener(event -> doLogin());
        form.add(loginButton);
        getRootPane().setDefaultButton(loginButton);

        root.add(header, BorderLayout.NORTH);
        root.add(form, BorderLayout.CENTER);
        KeyAdapter enter = new KeyAdapter() {
            @Override public void keyPressed(KeyEvent event) {
                if (event.getKeyCode() == KeyEvent.VK_ENTER) doLogin();
            }
        };
        usernameField.addKeyListener(enter);
        passwordField.addKeyListener(enter);
        setContentPane(root);
        setPreferredSize(new Dimension(420, 440));
    }

    private void doLogin() {
        if (!loginButton.isEnabled()) return;
        String username = usernameField.getText().trim();
        char[] password = passwordField.getPassword();
        if (username.isEmpty() || password.length == 0) {
            Arrays.fill(password, '\0');
            errorLabel.setText("Username and password are required.");
            return;
        }
        passwordField.setText("");
        loginButton.setEnabled(false);
        errorLabel.setText("Signing in...");

        new SwingWorker<User, Void>() {
            @Override
            protected User doInBackground() throws Exception {
                return userService.authenticate(username, password);
            }

            @Override
            protected void done() {
                boolean passwordChangeStarted = false;
                try {
                    User user = get();
                    if (user == null) {
                        Arrays.fill(password, '\0');
                        errorLabel.setText("Invalid username or password.");
                        return;
                    }
                    if (userService.requiresCredentialChange(user, password)) {
                        char[] replacement = requestReplacementPassword();
                        if (replacement == null) {
                            Arrays.fill(password, '\0');
                            return;
                        }
                        passwordChangeStarted = true;
                        changePassword(user, password, replacement);
                    } else {
                        Arrays.fill(password, '\0');
                        finishLogin(user);
                    }
                } catch (Exception ex) {
                    Arrays.fill(password, '\0');
                    errorLabel.setText("Sign-in could not be completed. Check the database and audit log availability.");
                } finally {
                    if (!passwordChangeStarted) loginButton.setEnabled(true);
                }
            }
        }.execute();
    }

    private void changePassword(User user, char[] currentPassword, char[] replacement) {
        loginButton.setEnabled(false);
        errorLabel.setText("Changing the legacy password...");
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                try {
                    userService.changeOwnPassword(user, currentPassword, replacement);
                    return null;
                } finally {
                    Arrays.fill(currentPassword, '\0');
                    Arrays.fill(replacement, '\0');
                }
            }

            @Override
            protected void done() {
                try {
                    get();
                    finishLogin(user);
                } catch (Exception ex) {
                    errorLabel.setText("Password change failed. The account was not signed in.");
                    passwordField.setText("");
                } finally {
                    loginButton.setEnabled(true);
                }
            }
        }.execute();
    }

    private char[] requestReplacementPassword() {
        JPasswordField replacementField = new JPasswordField(20);
        JPasswordField confirmationField = new JPasswordField(20);
        JPanel panel = new JPanel(new GridLayout(0, 1, 0, 5));
        panel.add(new JLabel("Set a unique password (12-128 characters):"));
        panel.add(replacementField);
        panel.add(new JLabel("Confirm password:"));
        panel.add(confirmationField);
        while (true) {
            int choice = JOptionPane.showConfirmDialog(this, panel,
                    "Change legacy password", JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.WARNING_MESSAGE);
            if (choice != JOptionPane.OK_OPTION) return null;
            char[] replacement = replacementField.getPassword();
            char[] confirmation = confirmationField.getPassword();
            boolean valid = replacement.length >= 12 && replacement.length <= 128
                    && Arrays.equals(replacement, confirmation);
            Arrays.fill(confirmation, '\0');
            if (valid) return replacement;
            Arrays.fill(replacement, '\0');
            JOptionPane.showMessageDialog(this,
                    "Passwords must match and be between 12 and 128 characters.",
                    "Invalid password", JOptionPane.ERROR_MESSAGE);
            replacementField.setText("");
            confirmationField.setText("");
        }
    }

    private void finishLogin(User user) {
        AppSession.getInstance().login(user);
        authenticated = true;
        dispose();
    }

    public boolean isAuthenticated() {
        return authenticated;
    }

    private JLabel fieldLabel(String text) {
        JLabel label = new JLabel(text);
        label.setFont(UITheme.FONT_SUBHEADING);
        label.setForeground(UITheme.TEXT_SECONDARY);
        label.setAlignmentX(Component.LEFT_ALIGNMENT);
        return label;
    }

    private JTextField styledTextField() {
        JTextField field = new JTextField();
        styleTextField(field);
        return field;
    }

    private void styleTextField(JTextField field) {
        UITheme.styleTextField(field);
        field.setMaximumSize(new Dimension(300, 38));
        field.setAlignmentX(Component.LEFT_ALIGNMENT);
    }
}
