package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 222 (E2276–E2286). */
@Component
public class EnhancementBatchPhase222Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase222Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(222, 2276, 2286, 766,
                List.of("E2276", "E2277", "E2278", "E2279", "E2280", "E2281", "E2282", "E2283", "E2284", "E2285", "E2286"));
    }
}
