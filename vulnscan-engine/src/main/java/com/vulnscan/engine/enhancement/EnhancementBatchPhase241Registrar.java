package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 241 (E2485–E2495). */
@Component
public class EnhancementBatchPhase241Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase241Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(241, 2485, 2495, 785,
                List.of("E2485", "E2486", "E2487", "E2488", "E2489", "E2490", "E2491", "E2492", "E2493", "E2494", "E2495"));
    }
}
