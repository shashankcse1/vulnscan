package com.vulnscan.server.dto;

import com.vulnscan.core.domain.ScanTargetType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

import java.util.HashMap;
import java.util.Map;

public class CreateScanRequest {

    @NotNull
    private ScanTargetType targetType;

    @NotBlank
    private String target;

    private Map<String, String> options = new HashMap<>();

    private boolean wait;

    public ScanTargetType getTargetType() {
        return targetType;
    }

    public void setTargetType(ScanTargetType targetType) {
        this.targetType = targetType;
    }

    public String getTarget() {
        return target;
    }

    public void setTarget(String target) {
        this.target = target;
    }

    public Map<String, String> getOptions() {
        return options;
    }

    public void setOptions(Map<String, String> options) {
        this.options = options;
    }

    public boolean isWait() {
        return wait;
    }

    public void setWait(boolean wait) {
        this.wait = wait;
    }
}
