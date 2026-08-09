package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 561 (E5982–E5992). */
@Component
public class EnhancementBatchPhase561Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase561Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(561, 5982, 5992, 1118,
                List.of("E5982", "E5983", "E5984", "E5985", "E5986", "E5987", "E5988", "E5989", "E5990", "E5991", "E5992"));
    }
}
