package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 206 (E2100–E2110). */
@Component
public class EnhancementBatchPhase206Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase206Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(206, 2100, 2110, 750,
                List.of("E2100", "E2101", "E2102", "E2103", "E2104", "E2105", "E2106", "E2107", "E2108", "E2109", "E2110"));
    }
}
