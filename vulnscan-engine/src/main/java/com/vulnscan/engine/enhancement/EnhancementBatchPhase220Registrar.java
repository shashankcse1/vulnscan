package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 220 (E2254–E2264). */
@Component
public class EnhancementBatchPhase220Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase220Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(220, 2254, 2264, 764,
                List.of("E2254", "E2255", "E2256", "E2257", "E2258", "E2259", "E2260", "E2261", "E2262", "E2263", "E2264"));
    }
}
