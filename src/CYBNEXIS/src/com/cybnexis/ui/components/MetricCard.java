package com.cybnexis.ui.components;

import com.cybnexis.ui.util.UITheme;
import com.cybnexis.ui.util.UIIcons;

import javax.swing.*;
import javax.swing.border.EmptyBorder;
import java.awt.*;

/**
 * Compact metric tile for the dashboard: icon, label, and large value.
 */
public class MetricCard extends JPanel {

    private final JLabel valueLabel;
    private final JLabel labelText;

    public MetricCard(UIIcons.Name icon, String label, String value, Color accentColor) {
        setBackground(UITheme.BG_CARD);
        setBorder(BorderFactory.createCompoundBorder(
            BorderFactory.createLineBorder(UITheme.BORDER_COLOR),
            new EmptyBorder(UITheme.PAD_MD + 2, UITheme.PAD_MD + 2, UITheme.PAD_MD + 2, UITheme.PAD_MD + 2)));
        setLayout(new BorderLayout(0, 10));
        setMinimumSize(new Dimension(170, 104));
        setPreferredSize(new Dimension(210, 116));

        // Top row: icon + label
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        top.setBackground(UITheme.BG_CARD);

        JLabel iconLbl = new JLabel(UIIcons.of(icon, accentColor, 20));

        labelText = new JLabel(label.toUpperCase());
        labelText.setFont(UITheme.FONT_BADGE);
        labelText.setForeground(UITheme.TEXT_SECONDARY);

        top.add(iconLbl);
        top.add(labelText);

        // Value
        valueLabel = new JLabel(value);
        valueLabel.setFont(new Font("Segoe UI", Font.BOLD, 32));
        valueLabel.setForeground(accentColor);
        valueLabel.setBorder(new EmptyBorder(0, 2, 0, 0));

        add(top,        BorderLayout.NORTH);
        add(valueLabel, BorderLayout.CENTER);
    }

    public void setValue(String value) {
        SwingUtilities.invokeLater(() -> valueLabel.setText(value));
    }

    public void setAccentColor(Color color) {
        valueLabel.setForeground(color);
    }
}
