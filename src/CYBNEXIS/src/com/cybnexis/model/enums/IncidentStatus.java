package com.cybnexis.model.enums;

public enum IncidentStatus {
    OPEN("Open",          "#2196F3"),
    INVESTIGATING("Investigating", "#FF9800"),
    RESOLVED("Resolved",  "#4CAF50"),
    CLOSED("Closed",      "#607D8B");

    private final String label;
    private final String color;

    IncidentStatus(String label, String color) {
        this.label = label;
        this.color = color;
    }

    public String getLabel() { return label; }
    public String getColor() { return color; }
}
