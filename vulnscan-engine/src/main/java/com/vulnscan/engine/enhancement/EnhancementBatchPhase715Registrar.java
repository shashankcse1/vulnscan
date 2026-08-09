package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 715 (E7676–E7686). */
@Component
public class EnhancementBatchPhase715Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase715Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(715, 7676, 7686, 1272,
                List.of("E7676", "E7677", "E7678", "E7679", "E7680", "E7681", "E7682", "E7683", "E7684", "E7685", "E7686"));
    }
}
