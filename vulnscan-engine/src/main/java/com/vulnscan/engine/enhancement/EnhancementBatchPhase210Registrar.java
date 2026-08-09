package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 210 (E2144–E2154). */
@Component
public class EnhancementBatchPhase210Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase210Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(210, 2144, 2154, 754,
                List.of("E2144", "E2145", "E2146", "E2147", "E2148", "E2149", "E2150", "E2151", "E2152", "E2153", "E2154"));
    }
}
