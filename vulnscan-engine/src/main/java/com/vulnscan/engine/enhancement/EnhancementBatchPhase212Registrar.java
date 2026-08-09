package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 212 (E2166–E2176). */
@Component
public class EnhancementBatchPhase212Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase212Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(212, 2166, 2176, 756,
                List.of("E2166", "E2167", "E2168", "E2169", "E2170", "E2171", "E2172", "E2173", "E2174", "E2175", "E2176"));
    }
}
