package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 34 (E0236–E0246). */
@Component
public class EnhancementBatchPhase34Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase34Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(34, 236, 246, 552,
                List.of("E0236", "E0237", "E0238", "E0239", "E0240", "E0241", "E0242", "E0243", "E0244", "E0245", "E0246"));
    }
}
