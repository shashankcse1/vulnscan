package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 231 (E2375–E2385). */
@Component
public class EnhancementBatchPhase231Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase231Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(231, 2375, 2385, 775,
                List.of("E2375", "E2376", "E2377", "E2378", "E2379", "E2380", "E2381", "E2382", "E2383", "E2384", "E2385"));
    }
}
