package com.cybnexis.model.enums;

public enum AlertStatus {
    NEW("New", "#2196F3"),
    ACKNOWLEDGED("Acknowledged", "#FF9800"),
    LINKED("Linked to Incident", "#9C27B0"),
    CLOSED("Closed", "#607D8B");

    private final String label;
    private final String color;

    AlertStatus(String label, String color) {
        this.label = label;
        this.color = color;
    }

    public String getLabel() { return label; }
    public String getColor() { return color; }
}
