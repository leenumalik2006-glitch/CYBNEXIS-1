package com.cybnexis.ui.util;

import javax.swing.Icon;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;

/** Lightweight, scalable line icons for the CYBNEXIS a. */
public final class UIIcons {

    public enum Name {
        DASHBOARD, NETWORK, ALERT, INCIDENT, SHIELD, GRAPH, FILE, BLOCK,
        SETTINGS, AUDIT, REPORT, REFRESH, CHECK, FLAG, EDIT, EYE, ADD, ARROW, CLOSE,
        KEY, USER, PLAY, STOP, LINK, TIMELINE, UNDO, CLEAR, VERIFY
    }

    private UIIcons() {}

    public static Icon of(Name name, Color color, int size) {
        return new VectorIcon(name, color, size);
    }

    private static final class VectorIcon implements Icon {
        private final Name name;
        private final Color color;
        private final int size;

        private VectorIcon(Name name, Color color, int size) {
            this.name = name;
            this.color = color;
            this.size = size;
        }

        @Override public int getIconWidth() { return size; }
        @Override public int getIconHeight() { return size; }

        @Override public void paintIcon(Component component, Graphics graphics, int x, int y) {
            Graphics2D g = (Graphics2D) graphics.create();
            g.translate(x, y);
            g.scale(size / 24.0, size / 24.0);
            g.setColor(color);
            g.setStroke(new BasicStroke(1.8f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            draw(g);
            g.dispose();
        }

        private void draw(Graphics2D g) {
            switch (name) {
                case DASHBOARD:
                    g.drawRoundRect(3, 3, 8, 8, 2, 2);
                    g.drawRoundRect(13, 3, 8, 5, 2, 2);
                    g.drawRoundRect(13, 10, 8, 11, 2, 2);
                    g.drawRoundRect(3, 13, 8, 8, 2, 2);
                    break;
                case NETWORK:
                case GRAPH:
                    g.drawLine(6, 6, 17, 7);
                    g.drawLine(6, 6, 8, 18);
                    g.drawLine(17, 7, 18, 18);
                    g.drawLine(8, 18, 18, 18);
                    g.drawLine(6, 6, 18, 18);
                    g.fillOval(3, 3, 6, 6);
                    g.fillOval(14, 4, 6, 6);
                    g.fillOval(5, 15, 6, 6);
                    g.fillOval(15, 15, 6, 6);
                    break;
                case ALERT:
                    Path2D triangle = new Path2D.Double();
                    triangle.moveTo(12, 3); triangle.lineTo(22, 21);
                    triangle.lineTo(2, 21); triangle.closePath();
                    g.draw(triangle);
                    g.drawLine(12, 9, 12, 14);
                    g.fillOval(11, 17, 2, 2);
                    break;
                case INCIDENT:
                case FILE:
                case VERIFY:
                    g.drawRoundRect(5, 3, 14, 18, 2, 2);
                    g.drawLine(9, 8, 15, 8);
                    g.drawLine(9, 12, 15, 12);
                    if (name == Name.VERIFY) {
                        g.drawLine(9, 16, 11, 18);
                        g.drawLine(11, 18, 16, 14);
                    } else {
                        g.drawLine(9, 16, 15, 16);
                    }
                    break;
                case SHIELD:
                case BLOCK:
                    Path2D shield = new Path2D.Double();
                    shield.moveTo(12, 2); shield.lineTo(20, 5);
                    shield.lineTo(19, 13); shield.quadTo(18, 18, 12, 22);
                    shield.quadTo(6, 18, 5, 13); shield.lineTo(4, 5);
                    shield.closePath();
                    g.draw(shield);
                    if (name == Name.BLOCK) g.drawLine(8, 12, 16, 12);
                    break;
                case SETTINGS:
                    g.drawOval(8, 8, 8, 8);
                    for (int i = 0; i < 8; i++) {
                        double a = Math.PI * i / 4;
                        int x1 = (int) Math.round(12 + Math.cos(a) * 7);
                        int y1 = (int) Math.round(12 + Math.sin(a) * 7);
                        int x2 = (int) Math.round(12 + Math.cos(a) * 10);
                        int y2 = (int) Math.round(12 + Math.sin(a) * 10);
                        g.drawLine(x1, y1, x2, y2);
                    }
                    break;
                case AUDIT:
                    g.drawRoundRect(5, 3, 14, 18, 2, 2);
                    g.drawLine(9, 8, 15, 8);
                    g.drawLine(9, 12, 15, 12);
                    g.drawLine(9, 16, 15, 16);
                    g.drawLine(7, 8, 8, 9);
                    g.drawLine(8, 9, 10, 6);
                    break;
                case REPORT:
                    g.drawRoundRect(5, 3, 14, 18, 2, 2);
                    g.drawLine(9, 8, 15, 8);
                    g.drawLine(9, 12, 15, 12);
                    g.drawLine(9, 16, 11, 16);
                    g.drawLine(14, 16, 16, 16);
                    break;
                case REFRESH:
                    g.drawArc(4, 4, 16, 16, 45, 285);
                    g.drawLine(17, 3, 20, 7);
                    g.drawLine(20, 7, 15, 8);
                    break;
                case CHECK:
                    g.drawLine(4, 13, 10, 19);
                    g.drawLine(10, 19, 21, 6);
                    break;
                case FLAG:
                    g.drawLine(6, 21, 6, 3);
                    g.drawLine(7, 4, 19, 7);
                    g.drawLine(19, 7, 7, 12);
                    break;
                case EDIT:
                    g.drawLine(5, 19, 7, 14);
                    g.drawLine(7, 14, 16, 5);
                    g.drawLine(16, 5, 20, 9);
                    g.drawLine(20, 9, 11, 18);
                    g.drawLine(11, 18, 5, 19);
                    break;
                case EYE:
                    g.drawArc(2, 6, 20, 12, 0, 180);
                    g.drawArc(2, 6, 20, 12, 180, 180);
                    g.drawOval(9, 8, 6, 6);
                    break;
                case ADD:
                    g.drawLine(12, 4, 12, 20);
                    g.drawLine(4, 12, 20, 12);
                    break;
                case ARROW:
                    g.drawLine(4, 12, 20, 12);
                    g.drawLine(14, 6, 20, 12);
                    g.drawLine(20, 12, 14, 18);
                    break;
                case CLOSE:
                case CLEAR:
                    g.drawLine(5, 5, 19, 19);
                    g.drawLine(19, 5, 5, 19);
                    break;
                case KEY:
                    g.drawOval(3, 6, 11, 11);
                    g.drawLine(13, 14, 21, 14);
                    g.drawLine(18, 14, 18, 18);
                    g.drawLine(21, 14, 21, 17);
                    break;
                case USER:
                    g.drawOval(9, 3, 6, 6);
                    g.drawArc(4, 11, 16, 11, 0, 180);
                    break;
                case PLAY:
                    Path2D play = new Path2D.Double();
                    play.moveTo(7, 4); play.lineTo(20, 12); play.lineTo(7, 20);
                    play.closePath();
                    g.fill(play);
                    break;
                case STOP:
                    g.fillRoundRect(5, 5, 14, 14, 2, 2);
                    break;
                case LINK:
                    g.drawRoundRect(2, 7, 12, 8, 4, 4);
                    g.drawRoundRect(10, 9, 12, 8, 4, 4);
                    g.drawLine(8, 12, 16, 12);
                    break;
                case TIMELINE:
                    g.drawOval(3, 3, 18, 18);
                    g.drawLine(12, 6, 12, 12);
                    g.drawLine(12, 12, 17, 14);
                    break;
                case UNDO:
                    g.drawArc(5, 5, 15, 15, 210, 260);
                    g.drawLine(3, 8, 8, 8);
                    g.drawLine(3, 8, 3, 13);
                    break;
                default:
                    break;
            }
        }
    }
}
