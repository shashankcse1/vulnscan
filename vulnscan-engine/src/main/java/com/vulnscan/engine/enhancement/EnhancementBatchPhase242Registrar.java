package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 242 (E2496–E2506). */
@Component
public class EnhancementBatchPhase242Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase242Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(242, 2496, 2506, 786,
                List.of("E2496", "E2497", "E2498", "E2499", "E2500", "E2501", "E2502", "E2503", "E2504", "E2505", "E2506"));
    }
}
