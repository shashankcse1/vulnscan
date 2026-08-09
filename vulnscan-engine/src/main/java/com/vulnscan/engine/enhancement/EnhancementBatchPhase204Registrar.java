package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 204 (E2078–E2088). */
@Component
public class EnhancementBatchPhase204Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase204Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(204, 2078, 2088, 748,
                List.of("E2078", "E2079", "E2080", "E2081", "E2082", "E2083", "E2084", "E2085", "E2086", "E2087", "E2088"));
    }
}
