package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 251 (E2595–E2605). */
@Component
public class EnhancementBatchPhase251Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase251Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(251, 2595, 2605, 795,
                List.of("E2595", "E2596", "E2597", "E2598", "E2599", "E2600", "E2601", "E2602", "E2603", "E2604", "E2605"));
    }
}
