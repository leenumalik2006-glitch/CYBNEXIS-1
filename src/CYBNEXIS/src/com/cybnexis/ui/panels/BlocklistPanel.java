package com.cybnexis.ui.panels;

import com.cybnexis.config.AppSession;
import com.cybnexis.model.BlocklistEntry;
import com.cybnexis.service.BlocklistService;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.util.DateUtil;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;

/**
 * Simulated IP Blocklist panel (Admin only).
 * Uses CyberStack-based undo via BlocklistService.
 * No real firewall or OS-level blocking is performed.
 */
public class BlocklistPanel extends JPanel {

    private final BlocklistService blocklistService;

    private final String[] COLS = {"IP Address","Reason","Added By","Added At","Active"};
    private final DefaultTableModel model = new DefaultTableModel(COLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    private final CyberTable table;
    private JLabel stackSizeLabel;
    private JTextField searchField;

    public BlocklistPanel(BlocklistService blocklistService) {
        this.blocklistService = blocklistService;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage("No blocklist history is available.");
        searchField = UITheme.searchField("Search blocklist history");
        table.attachQuickFilter(searchField);
        table.getColumnModel().getColumn(0).setPreferredWidth(120);
        table.getColumnModel().getColumn(1).setPreferredWidth(300);

        add(buildHeader(),        BorderLayout.NORTH);
        add(table.inScrollPane(), BorderLayout.CENTER);
        add(buildActionBar(),     BorderLayout.SOUTH);

        loadData();
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0,0,UITheme.PAD_SM,0));

        JLabel title = UITheme.iconLabel("Simulated IP Blocklist", UITheme.FONT_TITLE, UITheme.SEV_CRITICAL, UIIcons.Name.BLOCK);
        JLabel sub   = UITheme.label("ADMIN ONLY — Simulated blocking only. No real firewall or OS-level rules are modified.",
                                     UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        JPanel left = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        stackSizeLabel = UITheme.label("Undo stack: 0 actions", UITheme.FONT_SMALL, UITheme.ACCENT_CYAN);
        JButton refresh = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refresh.addActionListener(e -> loadData());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
        right.add(stackSizeLabel);
        right.add(refresh);

        p.add(left, BorderLayout.WEST);
        p.add(right, BorderLayout.EAST);
        return p;
    }

    private JPanel buildActionBar() {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, UITheme.PAD_SM, UITheme.PAD_SM));
        p.setBackground(UITheme.BG_SECONDARY);
        p.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_SM, UITheme.PAD_MD, UITheme.PAD_SM, UITheme.PAD_MD)));

        JButton blockBtn   = UITheme.dangerButton("Block IP", UIIcons.Name.BLOCK);
        JButton unblockBtn = UITheme.ghostButton("Unblock IP", UIIcons.Name.CHECK);
        JButton undoBtn    = UITheme.ghostButton("Undo Last Action", UIIcons.Name.UNDO);

        blockBtn.addActionListener(e   -> blockIP());
        unblockBtn.addActionListener(e -> unblockIP());
        undoBtn.addActionListener(e    -> undoLast());

        p.add(blockBtn); p.add(unblockBtn); p.add(undoBtn);
        return p;
    }

    private void loadData() {
        table.setEmptyMessage("Loading blocklist history...");
        new SwingWorker<List<BlocklistEntry>, Void>() {
            @Override protected List<BlocklistEntry> doInBackground() throws Exception {
                return blocklistService.getFullHistory();
            }
            @Override protected void done() {
                try {
                    model.setRowCount(0);
                    List<BlocklistEntry> entries = get();
                    table.setEmptyMessage("No blocklist history was returned.");
                    for (BlocklistEntry e : entries) {
                        model.addRow(new Object[]{
                            e.getIpAddress(),
                            e.getReason() != null ? e.getReason() : "—",
                            e.getAddedBy() != null ? e.getAddedBy() : "—",
                            DateUtil.format(e.getAddedAt()),
                            e.isActive() ? "Active" : "Removed"
                        });
                    }
                    stackSizeLabel.setText("Undo stack: " + blocklistService.undoStackSize() + " actions");
                } catch (Exception ex) {
                    table.setEmptyMessage(
                            "Blocklist history is unavailable. Check the connection and retry.");
                    showOperationError(ex);
                }
            }
        }.execute();
    }

    private void blockIP() {
        JTextField ipField = new JTextField(15);
        JTextField reasonField = new JTextField(25);
        JPanel form = new JPanel(new GridLayout(0,1,0,6));
        form.add(new JLabel("IP Address:")); form.add(ipField);
        form.add(new JLabel("Reason:"));    form.add(reasonField);

        int r = JOptionPane.showConfirmDialog(this, form, "Block IP (Simulated)", JOptionPane.OK_CANCEL_OPTION);
        if (r != JOptionPane.OK_OPTION) return;
        String ip = ipField.getText().trim();
        String reason = reasonField.getText().trim();
        if (ip.isEmpty()) return;

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                var user = AppSession.getInstance().getCurrentUser();
                blocklistService.blockIP(ip, reason, user);
                return null;
            }
            @Override protected void done() {
                try { get(); loadData(); }
                catch (Exception ex) { showOperationError(ex); }
            }
        }.execute();
    }

    private void unblockIP() {
        int row = table.getSelectedRow();
        if (row < 0) { JOptionPane.showMessageDialog(this, "Select an entry first."); return; }
        int modelRow = table.convertRowIndexToModel(row);
        String ip = (String) model.getValueAt(modelRow, 0);

        new SwingWorker<Void, Void>() {
            @Override protected Void doInBackground() throws Exception {
                var user = AppSession.getInstance().getCurrentUser();
                blocklistService.unblockIP(ip, user);
                return null;
            }
            @Override protected void done() {
                try { get(); loadData(); }
                catch (Exception ex) { showOperationError(ex); }
            }
        }.execute();
    }

    private void undoLast() {
        new SwingWorker<String, Void>() {
            @Override protected String doInBackground() throws Exception {
                var user = AppSession.getInstance().getCurrentUser();
                return blocklistService.undoLastAction(user);
            }
            @Override protected void done() {
                try {
                    String msg = get();
                    JOptionPane.showMessageDialog(BlocklistPanel.this, msg, "Undo", JOptionPane.INFORMATION_MESSAGE);
                    loadData();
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
