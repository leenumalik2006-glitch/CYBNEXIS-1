package com.cybnexis.ui.panels;

import com.cybnexis.model.IPRecord;
import com.cybnexis.model.enums.IPStatus;
import com.cybnexis.service.IPReputationService;
import com.cybnexis.ui.components.CyberTable;
import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;
import com.cybnexis.util.DateUtil;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.*;
import java.util.List;

public class ThreatIntelPanel extends JPanel {

    private final IPReputationService reputationService;

    private final String[] COLS = {"IP Address","Reputation Score","Threat Category","Status","Detections","First Seen","Last Seen","Notes"};
    private final DefaultTableModel model = new DefaultTableModel(COLS, 0) {
        @Override public boolean isCellEditable(int r, int c) { return false; }
    };

    private final CyberTable table;
    private JTextField searchField;

    public ThreatIntelPanel(IPReputationService reputationService) {
        this.reputationService = reputationService;
        setBackground(UITheme.BG_PRIMARY);
        setLayout(new BorderLayout(0, UITheme.PAD_MD));
        setBorder(new EmptyBorder(UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG, UITheme.PAD_LG));

        table = new CyberTable(model);
        table.setEmptyMessage("No IP reputation records are available.");
        searchField = UITheme.searchField("Search threat intelligence");
        table.attachQuickFilter(searchField);
        // Score column coloured
        table.getColumnModel().getColumn(1).setCellRenderer(new ScoreRenderer());
        // Status column coloured
        table.getColumnModel().getColumn(3).setCellRenderer(new StatusRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(120);
        table.getColumnModel().getColumn(7).setPreferredWidth(200);

        add(buildHeader(),        BorderLayout.NORTH);
        add(table.inScrollPane(), BorderLayout.CENTER);
        add(buildActionBar(),     BorderLayout.SOUTH);

        loadData();
    }

    private JPanel buildHeader() {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(UITheme.BG_PRIMARY);
        p.setBorder(new EmptyBorder(0, 0, UITheme.PAD_SM, 0));

        JLabel title = UITheme.iconLabel("IP Reputation & Threat Intelligence", UITheme.FONT_TITLE, UITheme.TEXT_PRIMARY, UIIcons.Name.SHIELD);
        JLabel sub   = UITheme.label("Per-IP reputation scores, threat categories and detection history — HashMap backed", UITheme.FONT_SMALL, UITheme.TEXT_MUTED);
        JPanel left  = new JPanel(new GridLayout(2,1)); left.setBackground(UITheme.BG_PRIMARY);
        left.add(title); left.add(sub);

        JButton refresh = UITheme.ghostButton("Refresh", UIIcons.Name.REFRESH);
        refresh.addActionListener(e -> loadData());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        right.setBackground(UITheme.BG_PRIMARY);
        right.add(searchField);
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

        JButton trustBtn  = UITheme.ghostButton("Mark Trusted", UIIcons.Name.CHECK);
        JButton flagBtn   = UITheme.ghostButton("Mark Flagged", UIIcons.Name.FLAG);
        JButton blockBtn  = UITheme.dangerButton("Mark Blocked", UIIcons.Name.BLOCK);
        JButton noteBtn   = UITheme.ghostButton("Add Note", UIIcons.Name.EDIT);

        trustBtn.addActionListener(e -> setStatus(IPStatus.TRUSTED));
        flagBtn.addActionListener(e  -> setStatus(IPStatus.FLAGGED));
        blockBtn.addActionListener(e -> setStatus(IPStatus.BLOCKED));
        noteBtn.addActionListener(e  -> addNote());

        p.add(trustBtn); p.add(flagBtn); p.add(blockBtn); p.add(noteBtn);
        return p;
    }

    private void loadData() {
        table.setEmptyMessage("Loading IP reputation records...");
        new SwingWorker<List<IPRecord>, Void>() {
            @Override protected List<IPRecord> doInBackground() throws Exception { return reputationService.getAll(); }
            @Override protected void done() {
                try {
                    model.setRowCount(0);
                    List<IPRecord> records = get();
                    table.setEmptyMessage("No IP reputation records were returned.");
                    for (IPRecord r : records) {
                        model.addRow(new Object[]{
                            r.getIpAddress(),
                            r.getReputationScore(),
                            r.getThreatCategory() != null ? r.getThreatCategory() : "-",
                            r.getStatus().getLabel(),
                            r.getDetectionCount(),
                            DateUtil.format(r.getFirstSeen()),
                            DateUtil.format(r.getLastSeen()),
                            r.getNotes() != null ? r.getNotes() : ""
                        });
                    }
                } catch (Exception ex) {
                    table.setEmptyMessage(
                            "IP reputation records are unavailable. Check the connection and retry.");
                    showServiceError(ex);
                }
            }
        }.execute();
    }

    private void setStatus(IPStatus status) {
        int row = table.getSelectedRow();
        if (row < 0) { noSel(); return; }
        String ip = (String) model.getValueAt(
                table.convertRowIndexToModel(row), 0);
        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                reputationService.setStatus(ip, status); return null;
            }
            @Override protected void done() {
                try { get(); loadData(); }
                catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void addNote() {
        int row = table.getSelectedRow();
        if (row < 0) { noSel(); return; }
        String ip = (String) model.getValueAt(
                table.convertRowIndexToModel(row), 0);
        String note = JOptionPane.showInputDialog(this, "Enter note for " + ip + ":", "Add Note", JOptionPane.PLAIN_MESSAGE);
        if (note == null) return;
        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                reputationService.setNotes(ip, note); return null;
            }
            @Override protected void done() {
                try { get(); loadData(); }
                catch (Exception ex) { showServiceError(ex); }
            }
        }.execute();
    }

    private void showServiceError(Exception exception) {
        JOptionPane.showMessageDialog(this,
                "The IP reputation operation failed. Check database availability.",
                "Operation Failed", JOptionPane.ERROR_MESSAGE);
    }

    private void noSel() { JOptionPane.showMessageDialog(this, "Select an IP first.", "No Selection", JOptionPane.WARNING_MESSAGE); }

    // ── Score renderer ────────────────────────────────────────
    static class ScoreRenderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object v,
                boolean sel, boolean foc, int row, int col) {
            super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            if (v instanceof Integer) {
                int score = (Integer) v;
                setForeground(score >= 80 ? UITheme.SEV_CRITICAL
                            : score >= 60 ? UITheme.SEV_HIGH
                            : score >= 40 ? UITheme.SEV_MEDIUM
                            : UITheme.GREEN_OK);
                setText(score + " / 100");
                setFont(UITheme.FONT_SUBHEADING);
            }
            setBackground(sel ? UITheme.ACCENT_BLUE : (row%2==0 ? UITheme.BG_SECONDARY : new Color(0x19,0x22,0x37)));
            setBorder(new EmptyBorder(0,8,0,8));
            return this;
        }
    }

    // ── Status renderer ───────────────────────────────────────
    static class StatusRenderer extends DefaultTableCellRenderer {
        @Override public Component getTableCellRendererComponent(JTable t, Object v,
                boolean sel, boolean foc, int row, int col) {
            super.getTableCellRendererComponent(t, v, sel, foc, row, col);
            if (v != null) {
                String s = v.toString();
                Color c = s.equals("Trusted") ? UITheme.GREEN_OK
                        : s.equals("Flagged")  ? UITheme.SEV_MEDIUM
                        : s.equals("Blocked")  ? UITheme.SEV_CRITICAL
                        : UITheme.TEXT_MUTED;
                setForeground(c);
                setText(s);
                setFont(UITheme.FONT_SUBHEADING);
            }
            setBackground(sel ? UITheme.ACCENT_BLUE : (row%2==0 ? UITheme.BG_SECONDARY : new Color(0x19,0x22,0x37)));
            setBorder(new EmptyBorder(0,8,0,8));
            return this;
        }
    }
}
