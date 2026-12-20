package com.cybnexis.model.enums;

public enum Severity {
    LOW(1, "#4CAF50"),
    MEDIUM(2, "#FFC107"),
    HIGH(3, "#FF5722"),
    CRITICAL(4, "#F44336");

    private final int level;
    private final String color;

    Severity(int level, String color) {
        this.level = level;
        this.color = color;
    }

    public int getLevel()  { return level; }
    public String getColor() { return color; }

    public static Severity fromScore(double score, double critThreshold, double highThreshold, double medThreshold) {
        if (score >= critThreshold) return CRITICAL;
        if (score >= highThreshold) return HIGH;
        if (score >= medThreshold)  return MEDIUM;
        return LOW;
    }
}
