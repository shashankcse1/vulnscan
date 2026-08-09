package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 743 (E7984–E7994). */
@Component
public class EnhancementBatchPhase743Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase743Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(743, 7984, 7994, 1300,
                List.of("E7984", "E7985", "E7986", "E7987", "E7988", "E7989", "E7990", "E7991", "E7992", "E7993", "E7994"));
    }
}
