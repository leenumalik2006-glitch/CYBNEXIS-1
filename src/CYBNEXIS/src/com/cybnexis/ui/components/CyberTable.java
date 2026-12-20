package com.cybnexis.ui.components;

import com.cybnexis.ui.util.UITheme;

import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.math.BigDecimal;
import java.util.Comparator;
import java.util.regex.Pattern;

/**
 * Styled dark-theme JTable with alternating row colours and
 * custom severity column rendering.
 */
public class CyberTable extends JTable {

    private String emptyMessage = "No records available.";

    public CyberTable(TableModel model) {
        super(model);
        applyStyle();
    }

    public CyberTable() {
        super();
        applyStyle();
    }

    private void applyStyle() {
        setBackground(UITheme.BG_SECONDARY);
        setForeground(UITheme.TEXT_PRIMARY);
        setFont(UITheme.FONT_BODY);
        setGridColor(UITheme.BORDER_COLOR);
        setRowHeight(38);
        setSelectionBackground(UITheme.ACCENT_BLUE);
        setSelectionForeground(Color.WHITE);
        setShowVerticalLines(false);
        setShowHorizontalLines(true);
        setFillsViewportHeight(true);
        setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        setIntercellSpacing(new Dimension(0, 1));
        setAutoCreateRowSorter(true);
        setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        TableRowSorter<TableModel> sorter = new TableRowSorter<>(getModel());
        Comparator<Object> valueComparator = (left, right) -> {
            if (left == right) return 0;
            if (left == null) return -1;
            if (right == null) return 1;
            if (left instanceof Number leftNumber
                    && right instanceof Number rightNumber) {
                return new BigDecimal(leftNumber.toString())
                        .compareTo(new BigDecimal(rightNumber.toString()));
            }
            return left.toString().compareToIgnoreCase(right.toString());
        };
        for (int column = 0; column < getModel().getColumnCount(); column++) {
            sorter.setComparator(column, valueComparator);
        }
        setRowSorter(sorter);
        getAccessibleContext().setAccessibleName("CYBNEXIS data table");

        // Header styling
        JTableHeader header = getTableHeader();
        header.setBackground(UITheme.BG_CARD);
        header.setForeground(UITheme.TEXT_SECONDARY);
        header.setFont(UITheme.FONT_SUBHEADING);
        header.setReorderingAllowed(false);
        header.setPreferredSize(new Dimension(header.getPreferredSize().width, 40));
        header.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, UITheme.BORDER_COLOR));
        header.setToolTipText("Select a column heading to sort");

        // Alternating row renderer
        setDefaultRenderer(Object.class, new AlternatingRowRenderer());
    }

    // ── Alternating row renderer ──────────────────────────────
    public static class AlternatingRowRenderer extends DefaultTableCellRenderer {
        private static final Color ROW_ALT = new Color(0x19, 0x22, 0x37);

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            setFont(UITheme.FONT_BODY);
            setBorder(new javax.swing.border.EmptyBorder(0, 8, 0, 8));

            if (isSelected) {
                setBackground(UITheme.ACCENT_BLUE);
                setForeground(Color.WHITE);
            } else {
                setBackground(row % 2 == 0 ? UITheme.BG_SECONDARY : ROW_ALT);
                setForeground(UITheme.TEXT_PRIMARY);
            }
            setToolTipText(value == null ? null : value.toString());
            return this;
        }
    }

    // ── Severity column renderer ──────────────────────────────
    public static class SeverityRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean isSelected, boolean hasFocus, int row, int column) {
            super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (value != null) {
                String sev = value.toString().toUpperCase();
                setForeground(UITheme.severityColor(sev));
                setText(value.toString());
                setFont(UITheme.FONT_SUBHEADING);
            }
            if (!isSelected) setBackground(row % 2 == 0 ? UITheme.BG_SECONDARY : new Color(0x19, 0x22, 0x37));
            else setBackground(UITheme.ACCENT_BLUE);
            setBorder(new javax.swing.border.EmptyBorder(0, 8, 0, 8));
            return this;
        }
    }

    // ── Wrapped in a scroll pane ──────────────────────────────
    public JScrollPane inScrollPane() {
        JScrollPane sp = new JScrollPane(this);
        sp.setBackground(UITheme.BG_SECONDARY);
        sp.getViewport().setBackground(UITheme.BG_SECONDARY);
        sp.setBorder(BorderFactory.createLineBorder(UITheme.BORDER_COLOR));
        return sp;
    }

    public void setEmptyMessage(String message) {
        emptyMessage = message == null || message.isBlank()
                ? "No records available." : message;
        repaint();
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        super.paintComponent(graphics);
        if (getRowCount() != 0) return;
        Graphics2D g = (Graphics2D) graphics.create();
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setFont(UITheme.FONT_BODY);
        g.setColor(UITheme.TEXT_MUTED);
        FontMetrics metrics = g.getFontMetrics();
        g.drawString(emptyMessage,
                Math.max(12, (getWidth() - metrics.stringWidth(emptyMessage)) / 2),
                Math.max(metrics.getAscent() + 8, getHeight() / 2));
        g.dispose();
    }

    public void attachQuickFilter(JTextField field) {
        field.setToolTipText("Filter visible rows; clear the field to show all rows.");
        field.getAccessibleContext().setAccessibleName("Filter table rows");
        field.getDocument().addDocumentListener(new javax.swing.event.DocumentListener() {
            private void updateFilter() {
                String query = field.getText().trim();
                TableRowSorter<?> sorter = (TableRowSorter<?>) getRowSorter();
                setEmptyMessage(query.isEmpty()
                        ? "No records available."
                        : "No rows match the current filter.");
                sorter.setRowFilter(query.isEmpty()
                        ? null : RowFilter.regexFilter("(?i)" + Pattern.quote(query)));
            }

            @Override public void insertUpdate(javax.swing.event.DocumentEvent event) {
                updateFilter();
            }

            @Override public void removeUpdate(javax.swing.event.DocumentEvent event) {
                updateFilter();
            }

            @Override public void changedUpdate(javax.swing.event.DocumentEvent event) {
                updateFilter();
            }
        });
    }
}
