package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 23 (E0115–E0125). */
@Component
public class EnhancementBatchPhase23Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase23Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(23, 115, 125, 541,
                List.of("E0115", "E0116", "E0117", "E0118", "E0119", "E0120", "E0121", "E0122", "E0123", "E0124", "E0125"));
    }
}
