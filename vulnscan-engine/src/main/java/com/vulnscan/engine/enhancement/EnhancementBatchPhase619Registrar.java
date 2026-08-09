package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 619 (E6620–E6630). */
@Component
public class EnhancementBatchPhase619Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase619Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(619, 6620, 6630, 1176,
                List.of("E6620", "E6621", "E6622", "E6623", "E6624", "E6625", "E6626", "E6627", "E6628", "E6629", "E6630"));
    }
}
