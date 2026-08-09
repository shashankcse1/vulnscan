package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 218 (E2232–E2242). */
@Component
public class EnhancementBatchPhase218Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase218Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(218, 2232, 2242, 762,
                List.of("E2232", "E2233", "E2234", "E2235", "E2236", "E2237", "E2238", "E2239", "E2240", "E2241", "E2242"));
    }
}
