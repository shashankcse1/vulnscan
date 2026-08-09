package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 216 (E2210–E2220). */
@Component
public class EnhancementBatchPhase216Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase216Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(216, 2210, 2220, 760,
                List.of("E2210", "E2211", "E2212", "E2213", "E2214", "E2215", "E2216", "E2217", "E2218", "E2219", "E2220"));
    }
}
