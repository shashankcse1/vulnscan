package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 493 (E5234–E5244). */
@Component
public class EnhancementBatchPhase493Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase493Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(493, 5234, 5244, 1050,
                List.of("E5234", "E5235", "E5236", "E5237", "E5238", "E5239", "E5240", "E5241", "E5242", "E5243", "E5244"));
    }
}
