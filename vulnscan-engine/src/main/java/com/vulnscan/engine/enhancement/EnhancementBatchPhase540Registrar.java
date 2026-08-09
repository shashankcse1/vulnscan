package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 540 (E5751–E5761). */
@Component
public class EnhancementBatchPhase540Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase540Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(540, 5751, 5761, 1097,
                List.of("E5751", "E5752", "E5753", "E5754", "E5755", "E5756", "E5757", "E5758", "E5759", "E5760", "E5761"));
    }
}
