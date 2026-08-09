package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 248 (E2562–E2572). */
@Component
public class EnhancementBatchPhase248Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase248Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(248, 2562, 2572, 792,
                List.of("E2562", "E2563", "E2564", "E2565", "E2566", "E2567", "E2568", "E2569", "E2570", "E2571", "E2572"));
    }
}
