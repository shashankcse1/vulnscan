package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 577 (E6158–E6168). */
@Component
public class EnhancementBatchPhase577Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase577Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(577, 6158, 6168, 1134,
                List.of("E6158", "E6159", "E6160", "E6161", "E6162", "E6163", "E6164", "E6165", "E6166", "E6167", "E6168"));
    }
}
