package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 244 (E2518–E2528). */
@Component
public class EnhancementBatchPhase244Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase244Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(244, 2518, 2528, 788,
                List.of("E2518", "E2519", "E2520", "E2521", "E2522", "E2523", "E2524", "E2525", "E2526", "E2527", "E2528"));
    }
}
