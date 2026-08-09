package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 642 (E6873–E6883). */
@Component
public class EnhancementBatchPhase642Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase642Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(642, 6873, 6883, 1199,
                List.of("E6873", "E6874", "E6875", "E6876", "E6877", "E6878", "E6879", "E6880", "E6881", "E6882", "E6883"));
    }
}
