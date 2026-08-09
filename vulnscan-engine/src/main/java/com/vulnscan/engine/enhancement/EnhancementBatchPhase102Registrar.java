package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 102 (E0984–E0994). */
@Component
public class EnhancementBatchPhase102Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase102Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(102, 984, 994, 620,
                List.of("E0984", "E0985", "E0986", "E0987", "E0988", "E0989", "E0990", "E0991", "E0992", "E0993", "E0994"));
    }
}
