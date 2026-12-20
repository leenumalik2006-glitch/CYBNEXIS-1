package com.cybnexis.ui.util;

import javax.swing.*;
import javax.swing.border.Border;
import javax.swing.border.EmptyBorder;
import java.awt.*;

/**
 * Central design system for CYBNEXIS.
 * Dark SOC-style theme — all colors, fonts, and spacing defined here.
 */
public class UITheme {

    // ── Palette ───────────────────────────────────────────────
    public static final Color BG_PRIMARY     = new Color(0x0B, 0x11, 0x19);
    public static final Color BG_SECONDARY   = new Color(0x11, 0x19, 0x25);
    public static final Color BG_CARD        = new Color(0x16, 0x20, 0x2E);
    public static final Color BG_HOVER       = new Color(0x20, 0x2C, 0x3B);
    public static final Color BG_SIDEBAR     = new Color(0x09, 0x0F, 0x17);

    public static final Color BORDER_COLOR   = new Color(0x26, 0x34, 0x46);
    public static final Color BORDER_LIGHT   = new Color(0x3A, 0x4B, 0x60);

    public static final Color ACCENT_CYAN    = new Color(0x35, 0xC5, 0xD8);
    public static final Color ACCENT_BLUE    = new Color(0x33, 0x7A, 0xFF);
    public static final Color ACCENT_PURPLE  = new Color(0x7C, 0x3A, 0xED);

    public static final Color TEXT_PRIMARY   = new Color(0xE8, 0xEE, 0xF8);
    public static final Color TEXT_SECONDARY = new Color(0x8A, 0x9B, 0xBF);
    public static final Color TEXT_MUTED     = new Color(0x78, 0x88, 0x9E);

    // Severity colours
    public static final Color SEV_CRITICAL   = new Color(0xEF, 0x44, 0x44);
    public static final Color SEV_HIGH       = new Color(0xF9, 0x73, 0x16);
    public static final Color SEV_MEDIUM     = new Color(0xEA, 0xB3, 0x08);
    public static final Color SEV_LOW        = new Color(0x22, 0xC5, 0x5E);

    // Status colours
    public static final Color STATUS_NEW     = new Color(0x3B, 0x82, 0xF6);
    public static final Color STATUS_ACK     = new Color(0xF9, 0x73, 0x16);
    public static final Color STATUS_LINKED  = new Color(0xA8, 0x55, 0xF7);
    public static final Color STATUS_CLOSED  = new Color(0x6B, 0x72, 0x80);

    public static final Color GREEN_OK       = new Color(0x22, 0xC5, 0x5E);
    public static final Color RED_ALERT      = new Color(0xEF, 0x44, 0x44);

    // ── Fonts ─────────────────────────────────────────────────
    public static final Font FONT_TITLE      = new Font("Segoe UI", Font.BOLD,  21);
    public static final Font FONT_HEADING    = new Font("Segoe UI", Font.BOLD,  16);
    public static final Font FONT_SUBHEADING = new Font("Segoe UI", Font.BOLD,  14);
    public static final Font FONT_BODY       = new Font("Segoe UI", Font.PLAIN, 13);
    public static final Font FONT_SMALL      = new Font("Segoe UI", Font.PLAIN, 12);
    public static final Font FONT_MONO       = new Font("Consolas",  Font.PLAIN, 12);
    public static final Font FONT_BADGE      = new Font("Segoe UI", Font.BOLD,  11);

    // ── Spacing ───────────────────────────────────────────────
    public static final int PAD_SM  = 8;
    public static final int PAD_MD  = 14;
    public static final int PAD_LG  = 22;
    public static final int PAD_XL  = 36;
    public static final int RADIUS  = 8;
    public static final int SIDEBAR_W = 232;

    // ── Borders ───────────────────────────────────────────────
    public static Border cardBorder()  { return new RoundedBorder(BORDER_COLOR, RADIUS); }
    public static Border padBorder()   { return new EmptyBorder(PAD_MD, PAD_MD, PAD_MD, PAD_MD); }
    public static Border padBorder(int v, int h) { return new EmptyBorder(v, h, v, h); }

    // ── Global Swing defaults ─────────────────────────────────
    public static void apply() {
        UIManager.put("Panel.background",           BG_PRIMARY);
        UIManager.put("Panel.font",                 FONT_BODY);
        UIManager.put("Label.font",                 FONT_BODY);
        UIManager.put("Button.font",                FONT_BODY);
        UIManager.put("TextField.font",             FONT_BODY);
        UIManager.put("TextArea.font",              FONT_BODY);
        UIManager.put("OptionPane.background",      BG_CARD);
        UIManager.put("Table.background",           BG_SECONDARY);
        UIManager.put("Table.foreground",           TEXT_PRIMARY);
        UIManager.put("Table.gridColor",            BORDER_COLOR);
        UIManager.put("Table.selectionBackground",  ACCENT_BLUE);
        UIManager.put("Table.selectionForeground",  Color.WHITE);
        UIManager.put("TableHeader.background",     BG_CARD);
        UIManager.put("TableHeader.foreground",     TEXT_SECONDARY);
        UIManager.put("ScrollPane.background",      BG_SECONDARY);
        UIManager.put("Viewport.background",        BG_SECONDARY);
        UIManager.put("ScrollBar.thumb",            BORDER_LIGHT);
        UIManager.put("ScrollBar.track",            BG_PRIMARY);
        UIManager.put("TextField.background",       BG_CARD);
        UIManager.put("TextField.foreground",       TEXT_PRIMARY);
        UIManager.put("TextField.caretForeground",  ACCENT_CYAN);
        UIManager.put("TextArea.background",        BG_CARD);
        UIManager.put("TextArea.foreground",        TEXT_PRIMARY);
        UIManager.put("TextArea.caretForeground",   ACCENT_CYAN);
        UIManager.put("ComboBox.background",        BG_CARD);
        UIManager.put("ComboBox.foreground",        TEXT_PRIMARY);
        UIManager.put("ComboBox.font",              FONT_BODY);
        UIManager.put("ComboBox.selectionBackground", BG_HOVER);
        UIManager.put("ComboBox.selectionForeground", TEXT_PRIMARY);
        UIManager.put("Label.foreground",           TEXT_PRIMARY);
        UIManager.put("Button.background",          BG_CARD);
        UIManager.put("Button.foreground",          TEXT_PRIMARY);
        UIManager.put("Button.font",                 FONT_BODY);
        UIManager.put("Button.focus",                BORDER_LIGHT);
        UIManager.put("Button.disabledText",        TEXT_MUTED);
        UIManager.put("ToolTip.background",         BG_CARD);
        UIManager.put("ToolTip.foreground",         TEXT_PRIMARY);
        UIManager.put("Dialog.background",          BG_CARD);
        UIManager.put("Dialog.font",                 FONT_BODY);
        UIManager.put("OptionPane.font",             FONT_BODY);
        UIManager.put("OptionPane.messageForeground", TEXT_PRIMARY);
        UIManager.put("OptionPane.buttonFont",       FONT_BODY);
        UIManager.put("TabbedPane.background",      BG_SECONDARY);
        UIManager.put("TabbedPane.foreground",      TEXT_PRIMARY);
        UIManager.put("TabbedPane.selected",        BG_CARD);
        UIManager.put("SplitPane.background",       BG_PRIMARY);
        UIManager.put("List.background",            BG_SECONDARY);
        UIManager.put("List.foreground",            TEXT_PRIMARY);
        UIManager.put("List.selectionBackground",   ACCENT_BLUE);
        UIManager.put("CheckBox.background",        BG_SECONDARY);
        UIManager.put("CheckBox.foreground",        TEXT_PRIMARY);
        UIManager.put("RadioButton.background",     BG_SECONDARY);
        UIManager.put("RadioButton.foreground",     TEXT_PRIMARY);
    }

    // ── Convenience factory methods ───────────────────────────
    public static JLabel label(String text, Font font, Color color) {
        JLabel l = new JLabel(text);
        l.setFont(font);
        l.setForeground(color);
        return l;
    }

    public static String escapeHtml(String text) {
        if (text == null) return "";
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    public static JLabel iconLabel(String text, Font font, Color color, UIIcons.Name icon) {
        JLabel label = label(text, font, color);
        label.setIcon(UIIcons.of(icon, color, 19));
        label.setIconTextGap(10);
        return label;
    }

    public static JPanel card() {
        JPanel p = new JPanel();
        p.setBackground(BG_CARD);
        p.setBorder(BorderFactory.createCompoundBorder(
            cardBorder(),
            new EmptyBorder(PAD_MD, PAD_MD, PAD_MD, PAD_MD)));
        return p;
    }

    public static JButton primaryButton(String text) {
        JButton btn = new JButton(text);
        btn.setBackground(ACCENT_BLUE);
        btn.setForeground(Color.WHITE);
        btn.setFont(FONT_SUBHEADING);
        btn.setFocusPainted(true);
        btn.setBorderPainted(false);
        btn.setOpaque(true);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(new EmptyBorder(10, 18, 10, 18));
        return btn;
    }

    public static JButton primaryButton(String text, UIIcons.Name icon) {
        return iconButton(primaryButton(text), icon, Color.WHITE);
    }

    public static JButton dangerButton(String text) {
        JButton btn = primaryButton(text);
        btn.setBackground(SEV_CRITICAL);
        return btn;
    }

    public static JButton dangerButton(String text, UIIcons.Name icon) {
        return iconButton(dangerButton(text), icon, Color.WHITE);
    }

    public static JButton ghostButton(String text) {
        JButton btn = new JButton(text);
        btn.setBackground(BG_CARD);
        btn.setForeground(TEXT_SECONDARY);
        btn.setFont(FONT_BODY);
        btn.setFocusPainted(true);
        btn.setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(BORDER_COLOR),
            new EmptyBorder(8, 14, 8, 14)));
        btn.setContentAreaFilled(true);
        btn.setOpaque(true);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return btn;
    }

    public static JButton ghostButton(String text, UIIcons.Name icon) {
        return iconButton(ghostButton(text), icon, TEXT_SECONDARY);
    }

    private static JButton iconButton(JButton button, UIIcons.Name icon, Color color) {
        button.setIcon(UIIcons.of(icon, color, 16));
        button.setIconTextGap(8);
        return button;
    }

    public static void styleTextField(JTextField field) {
        field.setBackground(BG_CARD);
        field.setForeground(TEXT_PRIMARY);
        field.setCaretColor(ACCENT_CYAN);
        field.setFont(FONT_BODY);
        field.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(BORDER_COLOR),
                new EmptyBorder(8, 10, 8, 10)));
    }

    public static void styleComboBox(JComboBox<?> comboBox) {
        comboBox.setBackground(BG_CARD);
        comboBox.setForeground(TEXT_PRIMARY);
        comboBox.setFont(FONT_BODY);
        comboBox.setFocusable(true);
    }

    public static JTextField searchField(String accessibleName) {
        JTextField field = new JTextField(16);
        styleTextField(field);
        field.getAccessibleContext().setAccessibleName(accessibleName);
        field.setToolTipText("Filters visible rows as you type.");
        return field;
    }

    public static Color severityColor(String sev) {
        if (sev == null) return TEXT_MUTED;
        switch (sev.toUpperCase()) {
            case "CRITICAL": return SEV_CRITICAL;
            case "HIGH":     return SEV_HIGH;
            case "MEDIUM":   return SEV_MEDIUM;
            case "LOW":      return SEV_LOW;
            default:         return TEXT_MUTED;
        }
    }

    // ── Rounded border helper ─────────────────────────────────
    public static class RoundedBorder implements Border {
        private final Color color;
        private final int   radius;
        public RoundedBorder(Color color, int radius) { this.color = color; this.radius = radius; }

        @Override public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(color);
            g2.drawRoundRect(x, y, w - 1, h - 1, radius, radius);
            g2.dispose();
        }
        @Override public Insets getBorderInsets(Component c) { return new Insets(1, 1, 1, 1); }
        @Override public boolean isBorderOpaque() { return false; }
    }
}
