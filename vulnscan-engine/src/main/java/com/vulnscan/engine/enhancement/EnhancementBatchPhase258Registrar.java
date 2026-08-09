package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 258 (E2672–E2682). */
@Component
public class EnhancementBatchPhase258Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase258Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(258, 2672, 2682, 802,
                List.of("E2672", "E2673", "E2674", "E2675", "E2676", "E2677", "E2678", "E2679", "E2680", "E2681", "E2682"));
    }
}
