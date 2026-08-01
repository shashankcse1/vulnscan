package com.vulnscan.core.domain;

public enum Severity {
    CRITICAL(100),
    HIGH(80),
    MEDIUM(50),
    LOW(20),
    INFO(5);

    private final int weight;

    Severity(int weight) {
        this.weight = weight;
    }

    public int getWeight() {
        return weight;
    }
}
