package com.cybnexis.ui.dialogs;

import com.cybnexis.model.User;
import com.cybnexis.service.UserService;
import com.cybnexis.ui.util.UITheme;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;
import java.util.Arrays;

public class InitialAdminDialog extends JDialog {

    private final UserService userService;
    private final JTextField usernameField = new JTextField();
    private final JTextField fullNameField = new JTextField();
    private final JPasswordField passwordField = new JPasswordField();
    private final JPasswordField confirmField = new JPasswordField();
    private final JLabel statusLabel = new JLabel(" ");
    private final JButton createButton = UITheme.primaryButton("Create administrator");
    private boolean created;

    public InitialAdminDialog(Frame owner, UserService userService) {
        super(owner, "CYBNEXIS — Initial Administrator Setup", true);
        this.userService = userService;
        buildUI();
        pack();
        setResizable(false);
        setLocationRelativeTo(owner);
    }

    private void buildUI() {
        JPanel root = new JPanel(new BorderLayout(UITheme.PAD_MD, UITheme.PAD_MD));
        root.setBackground(UITheme.BG_PRIMARY);
        root.setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        JLabel heading = UITheme.label("Create the first administrator account",
                UITheme.FONT_HEADING, UITheme.TEXT_PRIMARY);
        root.add(heading, BorderLayout.NORTH);

        JPanel fields = new JPanel(new GridLayout(0, 1, 0, UITheme.PAD_SM));
        fields.setBackground(UITheme.BG_PRIMARY);
        addField(fields, "Username", usernameField);
        addField(fields, "Full name (optional)", fullNameField);
        addField(fields, "Password (12-128 characters)", passwordField);
        addField(fields, "Confirm password", confirmField);
        root.add(fields, BorderLayout.CENTER);

        JPanel footer = new JPanel(new BorderLayout());
        footer.setBackground(UITheme.BG_PRIMARY);
        statusLabel.setForeground(UITheme.SEV_CRITICAL);
        footer.add(statusLabel, BorderLayout.CENTER);
        createButton.addActionListener(event -> createAccount());
        footer.add(createButton, BorderLayout.SOUTH);
        root.add(footer, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private void addField(JPanel panel, String label, JComponent field) {
        JPanel group = new JPanel(new BorderLayout(0, 4));
        group.setBackground(UITheme.BG_PRIMARY);
        JLabel title = UITheme.label(label, UITheme.FONT_SMALL, UITheme.TEXT_SECONDARY);
        group.add(title, BorderLayout.NORTH);
        field.setFont(UITheme.FONT_BODY);
        if (field instanceof JTextField textField) {
            UITheme.styleTextField(textField);
        }
        group.add(field, BorderLayout.CENTER);
        panel.add(group);
    }

    private void createAccount() {
        char[] password = passwordField.getPassword();
        char[] confirmation = confirmField.getPassword();
        passwordField.setText("");
        confirmField.setText("");
        if (!Arrays.equals(password, confirmation)) {
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            statusLabel.setText("Passwords do not match.");
            return;
        }
        if (password.length < 12 || password.length > 128) {
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
            statusLabel.setText("Password must be between 12 and 128 characters.");
            return;
        }

        createButton.setEnabled(false);
        statusLabel.setText("Creating administrator...");
        String username = usernameField.getText().trim();
        String fullName = fullNameField.getText().trim();
        new SwingWorker<User, Void>() {
            @Override
            protected User doInBackground() throws Exception {
                try {
                    return userService.createInitialAdmin(username, password, fullName);
                } finally {
                    Arrays.fill(password, '\0');
                }
            }

            @Override
            protected void done() {
                Arrays.fill(confirmation, '\0');
                try {
                    get();
                    created = true;
                    dispose();
                } catch (Exception ex) {
                    createButton.setEnabled(true);
                    statusLabel.setText("Could not create account. Check the username and database, then retry.");
                }
            }
        }.execute();
    }

    public boolean wasCreated() {
        return created;
    }
}
