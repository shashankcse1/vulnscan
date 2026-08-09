package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 245 (E2529–E2539). */
@Component
public class EnhancementBatchPhase245Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase245Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(245, 2529, 2539, 789,
                List.of("E2529", "E2530", "E2531", "E2532", "E2533", "E2534", "E2535", "E2536", "E2537", "E2538", "E2539"));
    }
}
