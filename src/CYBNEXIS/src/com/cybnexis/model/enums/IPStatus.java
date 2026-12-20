package com.cybnexis.model.enums;

public enum IPStatus {
    TRUSTED("Trusted",   "#4CAF50"),
    NEUTRAL("Neutral",   "#9E9E9E"),
    FLAGGED("Flagged",   "#FF9800"),
    BLOCKED("Blocked",   "#F44336");

    private final String label;
    private final String color;

    IPStatus(String label, String color) {
        this.label = label;
        this.color = color;
    }

    public String getLabel() { return label; }
    public String getColor() { return color; }
}
