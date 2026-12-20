package com.cybnexis.ui.panels;

import com.cybnexis.admin.AuditLogger;
import com.cybnexis.config.AppSession;
import com.cybnexis.model.AuditLog;
import com.cybnexis.model.User;
import com.cybnexis.model.enums.Role;
import com.cybnexis.service.UserService;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.util.DateUtil;
import com.cybnexis.integration.audit.CentralAuditService;
import com.cybnexis.integration.CentralApiException;
import com.cybnexis.integration.DesktopApiErrorMapper;
import com.cybnexis.integration.mode.BackendModeRouter;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;

public class AdminPanel extends JPanel {

    private final UserService  userService;
    private final AuditLogger  auditLogger;
    private final CentralAuditService centralAuditService;
    private final BackendModeRouter backendModeRouter;

    // Users table
    private final String[] UCOLS = {"ID","Username","Full Name","Role","Email","Active","Created","Last Login"};
    private final DefaultTableModel userModel = new DefaultTableModel(UCOLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final CyberTable userTable;

    // Audit log table
    private final String[] ACOLS = {"Time","User","Action","Target","Detail"};
    private final DefaultTableModel auditModel = new DefaultTableModel(ACOLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };
    private final CyberTable auditTable;
    private JTextField userSearchField;
    private JTextField auditSearchField;

    public AdminPanel(UserService userService, AuditLogger auditLogger) {
        this(userService, auditLogger, null);
    }

    public AdminPanel(UserService userService, AuditLogger auditLogger,
                      CentralAuditService centralAuditService) {
        this(userService, auditLogger, centralAuditService, null);
    }

    public AdminPanel(UserService userService, AuditLogger auditLogger,
                      CentralAuditService centralAuditService,
                      BackendModeRouter backendModeRouter) {
        this.userService = userService;
        this.auditLogger = auditLogger;
        this.centralAuditService = centralAuditService;
        this.backendModeRouter = backendModeRouter;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        userTable  = new CyberTable(userModel);
        auditTable = new CyberTable(auditModel);
        userTable.setEmptyMessage("No user accounts are available.");
        auditTable.setEmptyMessage(backendModeRouter != null
                && backendModeRouter.isCentralRequested()
                ? "Sign in to Central to load audit records."
                : "No audit records are available.");
        userSearchField = UITheme.searchField("Search users");
        auditSearchField = UITheme.searchField("Search audit log");
        userTable.attachQuickFilter(userSearchField);
        auditTable.attachQuickFilter(auditSearchField);
        userTable.getAccessibleContext().setAccessibleName("User management table");
        auditTable.getAccessibleContext().setAccessibleName("Audit log table");

        userTable.getColumnModel().getColumn(0).setPreferredWidth(40);
        auditTable.getColumnModel().getColumn(4).setPreferredWidth(350);

        add(buildHeader(), BorderLayout.NORTH);
        add(buildTabs(),   BorderLayout.CENTER);

        if (backendModeRouter == null || backendModeRouter.isLegacy()
                || backendModeRouter.isCentralOperational()) {
            loadAll();
        }
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0,0,UITheme.PAD_SM,0));
        boolean centralMode = backendModeRouter != null
                && !backendModeRouter.isLegacy();
        JLabel title = UITheme.iconLabel(
                centralMode ? "Central Audit Log" : "Administration",
                UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.AUDIT);
        JLabel sub   = UITheme.label(centralMode
                ? "Audited Central service records · read-only view"
                : "User management · Role-based access control · Audit log — Admin access only",
                                     UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        JPanel left = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);
        p.add(left, BorderLayout.WEST);
        return p;
    }

    private JTabbedPane buildTabs() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setBackground(UITheme.BG_SECONDARY);
        tabs.setForeground(UITheme.TEXT_PRIMARY);
        tabs.setFont(UITheme.FONT_SUBHEADING);

        boolean centralMode = backendModeRouter != null
                && !backendModeRouter.isLegacy();
        if (!centralMode) tabs.addTab("User Management", buildUserTab());
        tabs.addTab("Audit Log",       buildAuditTab());
        return tabs;
    }

    // ── User Management tab ───────────────────────────────────
    private JPanel buildUserTab() {
        JPanel p = new JPanel(new BorderLayout(0, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(UITheme.PAD_SM, 0, 0, 0));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_SM, UITheme.PAD_SM));
        actions.setBackground(UITheme.BG_SECONDARY);
        actions.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_MD, UITheme.PAD_SM, UITheme.PAD_MD)));
        actions.add(userSearchField);

        JButton addBtn      = UITheme.primaryButton("Add User", UIIcons.Name.USER);
        JButton disableBtn  = UITheme.ghostButton("Disable User", UIIcons.Name.CLOSE);
        JButton enableBtn   = UITheme.ghostButton("Enable User", UIIcons.Name.CHECK);
        JButton pwdBtn      = UITheme.ghostButton("Reset Password", UIIcons.Name.KEY);

        addBtn.addActionListener(e     -> showAddUserDialog());
        disableBtn.addActionListener(e -> setUserActive(false));
        enableBtn.addActionListener(e  -> setUserActive(true));
        pwdBtn.addActionListener(e     -> showResetPasswordDialog());

        actions.add(addBtn); actions.add(enableBtn); actions.add(disableBtn); actions.add(pwdBtn);

        p.add(actions,              BorderLayout.NORTH);
        p.add(userTable.inScrollPane(), BorderLayout.CENTER);
        return p;
    }

    // ── Audit Log tab ─────────────────────────────────────────
    private JPanel buildAuditTab() {
        JPanel p = new JPanel(new BorderLayout(0, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(UITheme.PAD_SM, 0, 0, 0));

        JButton refresh = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refresh.addActionListener(e -> loadAuditLog());
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT));
        top.setBackground(UITheme.BG_PRIMARY);
        top.add(auditSearchField);
        top.add(refresh);

        p.add(top,                   BorderLayout.NORTH);
        p.add(auditTable.inScrollPane(), BorderLayout.CENTER);
        return p;
    }

    // ── Data loading ──────────────────────────────────────────
    private void loadAll() {
        if (backendModeRouter == null || backendModeRouter.isLegacy()) {
            loadUsers();
        }
        loadAuditLog();
    }

    public void refreshCentralData() {
        if (backendModeRouter != null && backendModeRouter.isCentralOperational()) {
            loadAuditLog();
        }
    }

    public void clearCentralData() {
        auditModel.setRowCount(0);
        auditTable.clearSelection();
        auditTable.setEmptyMessage("Sign in to Central to load audit records.");
    }

    private void loadUsers() {
        new SwingWorker<List<User>, Void>() {
            @Override protected List<User> doInBackground() throws Exception {
                return userService.getAll(AppSession.getInstance().getCurrentUser());
            }
            @Override protected void done() {
                try {
                    userModel.setRowCount(0);
                    List<User> users = get();
                    userTable.setEmptyMessage("No user accounts were returned.");
                    for (User u : users) {
                        userModel.addRow(new Object[]{
                            u.getId(), u.getUsername(), u.getFullName() != null ? u.getFullName() : "—",
                            u.getRole().name(), u.getEmail() != null ? u.getEmail() : "—",
                            u.isActive() ? "Active" : "Disabled",
                            DateUtil.format(u.getCreatedAt()),
                            DateUtil.format(u.getLastLogin())
                        });
                    }
                } catch (Exception ex) { System.err.println("[Admin] User list could not be loaded."); }
            }
        }.execute();
    }

    private void loadAuditLog() {
        if (backendModeRouter != null && !backendModeRouter.isLegacy()
                && !backendModeRouter.isCentralOperational()) {
            auditModel.setRowCount(0);
            auditTable.setEmptyMessage("Sign in to Central to load audit records.");
            return;
        }
        auditTable.setEmptyMessage("Loading audit records...");
        new SwingWorker<List<AuditLog>, Void>() {
            @Override protected List<AuditLog> doInBackground() throws Exception {
                if (useCentral()) {
                    java.util.ArrayList<AuditLog> records =
                            new java.util.ArrayList<>();
                    Long cursor = null;
                    int pageCount = 0;
                    while (true) {
                        if (++pageCount > 10) break;
                        var page = centralAuditService.list(cursor, 50);
                        for (var dto : page.records()) {
                            AuditLog audit =
                                    com.cybnexis.integration.CentralDomainAdapter
                                            .toLegacyAudit(dto);
                            if (audit != null) records.add(audit);
                        }
                        if (page.nextCursor() == null
                                || page.nextCursor().equals(cursor)) break;
                        cursor = page.nextCursor();
                    }
                    return records;
                }
                return auditLogger.getRecent(200);
            }
            @Override protected void done() {
                try {
                    auditModel.setRowCount(0);
                    List<AuditLog> rows = get();
                    auditTable.setEmptyMessage("No audit records were returned.");
                    for (AuditLog l : rows) {
                        auditModel.addRow(new Object[]{
                            DateUtil.format(l.getTimestamp()),
                            l.getUsername(),
                            l.getAction(),
                            (l.getTargetType() != null ? l.getTargetType() : "") +
                            (l.getTargetId()   != null ? "/" + l.getTargetId() : ""),
                            l.getDetail()
                        });
                    }
                } catch (Exception ex) {
                    auditTable.setEmptyMessage(
                            "Audit records are unavailable. Check the connection and retry.");
                    showCentralAuditError(ex);
                }
            }
        }.execute();
    }

    // ── Actions ───────────────────────────────────────────────
    private boolean useCentral() throws CentralApiException {
        if (backendModeRouter == null) return false;
        if (backendModeRouter.isLegacy()) return false;
        backendModeRouter.requireCentralOperation();
        if (centralAuditService == null) {
            throw new CentralApiException("CENTRAL_SERVICE_UNAVAILABLE",
                    "The central audit service is unavailable.", null);
        }
        return true;
    }

    private void showCentralAuditError(Throwable throwable) {
        if (throwable instanceof CentralApiException centralException) {
            var error = DesktopApiErrorMapper.map(centralException);
            JOptionPane.showMessageDialog(this,
                    error.safeMessage(),
                    error.title(),
                    JOptionPane.ERROR_MESSAGE);
            return;
        }
        JOptionPane.showMessageDialog(this,
                "Central audit records could not be loaded.",
                "Audit Load Failed",
                JOptionPane.ERROR_MESSAGE);
    }

    private void showAddUserDialog() {
        JTextField unField   = new JTextField(20);
        JPasswordField pwField = new JPasswordField(20);
        JTextField nameField = new JTextField(20);
        JTextField emailField= new JTextField(20);
        JComboBox<Role> roleBox = new JComboBox<>(Role.values());

        JPanel form = new JPanel(new GridLayout(0,1,0,6));
        form.add(new JLabel("Username:"));  form.add(unField);
        form.add(new JLabel("Password:"));  form.add(pwField);
        form.add(new JLabel("Full Name:"));  form.add(nameField);
        form.add(new JLabel("Email:"));      form.add(emailField);
        form.add(new JLabel("Role:"));       form.add(roleBox);

        int r = JOptionPane.showConfirmDialog(this, form, "Add User", JOptionPane.OK_CANCEL_OPTION);
        if (r != JOptionPane.OK_OPTION) return;

        String un = unField.getText().trim();
        char[] pw = pwField.getPassword();
        pwField.setText("");
        if (un.isEmpty() || pw.length == 0) {
            java.util.Arrays.fill(pw, '\0');
            JOptionPane.showMessageDialog(this, "Username and password required.");
            return;
        }

        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                try {
                    userService.createUser(un, pw, (Role)roleBox.getSelectedItem(),
                        nameField.getText().trim(), emailField.getText().trim(),
                        AppSession.getInstance().getCurrentUser());
                    return null;
                } finally {
                    java.util.Arrays.fill(pw, '\0');
                }
            }
            @Override protected void done() {
                try { get(); loadUsers(); }
                catch (Exception ex) { showOperationError(ex); }
            }
        }.execute();
    }

    private void setUserActive(boolean active) {
        int row = userTable.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(this, "Select a user first."); return; }
        int modelRow = userTable.convertRowIndexToModel(row);
        int id = (int) userModel.getValueAt(modelRow, 0);
        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                userService.setActive(id, active, AppSession.getInstance().getCurrentUser());
                return null;
            }
            @Override protected void done() {
                try { get(); loadUsers(); }
                catch (Exception ex) { showOperationError(ex); }
            }
        }.execute();
    }

    private void showResetPasswordDialog() {
        int row = userTable.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(this, "Select a user first."); return; }
        int modelRow = userTable.convertRowIndexToModel(row);
        int id = (int) userModel.getValueAt(modelRow, 0);
        JPasswordField pwField = new JPasswordField(20);
        int r = JOptionPane.showConfirmDialog(this, pwField, "New Password", JOptionPane.OK_CANCEL_OPTION);
        if (r != JOptionPane.OK_OPTION) return;
        char[] pw = pwField.getPassword();
        pwField.setText("");
        if (pw.length == 0) {
            java.util.Arrays.fill(pw, '\0');
            return;
        }
        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                try {
                    userService.changePassword(id, pw, AppSession.getInstance().getCurrentUser());
                    return null;
                } finally {
                    java.util.Arrays.fill(pw, '\0');
                }
            }
            @Override protected void done() {
                try {
                    get();
                    loadUsers();
                    JOptionPane.showMessageDialog(AdminPanel.this, "Password updated.");
                } catch (Exception ex) { showOperationError(ex); }
            }
        }.execute();
    }

    private void showOperationError(Exception exception) {
        Throwable cause = exception.getCause() == null ? exception : exception.getCause();
        String message = cause instanceof IllegalArgumentException || cause instanceof IllegalStateException
                || cause instanceof SecurityException
                ? cause.getMessage()
                : "Operation failed. Check database and audit-log availability.";
        JOptionPane.showMessageDialog(this, message, "Operation Failed", JOptionPane.ERROR_MESSAGE);
    }
}
