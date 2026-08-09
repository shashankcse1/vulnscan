package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 224 (E2298–E2308). */
@Component
public class EnhancementBatchPhase224Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase224Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(224, 2298, 2308, 768,
                List.of("E2298", "E2299", "E2300", "E2301", "E2302", "E2303", "E2304", "E2305", "E2306", "E2307", "E2308"));
    }
}
