package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 207 (E2111–E2121). */
@Component
public class EnhancementBatchPhase207Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase207Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(207, 2111, 2121, 751,
                List.of("E2111", "E2112", "E2113", "E2114", "E2115", "E2116", "E2117", "E2118", "E2119", "E2120", "E2121"));
    }
}
