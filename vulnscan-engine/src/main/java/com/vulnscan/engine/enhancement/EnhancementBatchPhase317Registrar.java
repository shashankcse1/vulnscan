package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 317 (E3298–E3308). */
@Component
public class EnhancementBatchPhase317Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase317Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(317, 3298, 3308, 874,
                List.of("E3298", "E3299", "E3300", "E3301", "E3302", "E3303", "E3304", "E3305", "E3306", "E3307", "E3308"));
    }
}
