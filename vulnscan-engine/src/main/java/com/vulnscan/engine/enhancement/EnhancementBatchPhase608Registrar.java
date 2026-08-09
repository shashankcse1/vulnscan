package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 608 (E6499–E6509). */
@Component
public class EnhancementBatchPhase608Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase608Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(608, 6499, 6509, 1165,
                List.of("E6499", "E6500", "E6501", "E6502", "E6503", "E6504", "E6505", "E6506", "E6507", "E6508", "E6509"));
    }
}
