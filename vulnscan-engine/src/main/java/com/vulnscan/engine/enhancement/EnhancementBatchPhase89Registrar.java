package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 89 (E0841–E0851). */
@Component
public class EnhancementBatchPhase89Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase89Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(89, 841, 851, 607,
                List.of("E0841", "E0842", "E0843", "E0844", "E0845", "E0846", "E0847", "E0848", "E0849", "E0850", "E0851"));
    }
}
