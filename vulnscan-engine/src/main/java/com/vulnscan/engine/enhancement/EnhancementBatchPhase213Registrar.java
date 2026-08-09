package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 213 (E2177–E2187). */
@Component
public class EnhancementBatchPhase213Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase213Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(213, 2177, 2187, 757,
                List.of("E2177", "E2178", "E2179", "E2180", "E2181", "E2182", "E2183", "E2184", "E2185", "E2186", "E2187"));
    }
}
