package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 594 (E6345–E6355). */
@Component
public class EnhancementBatchPhase594Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase594Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(594, 6345, 6355, 1151,
                List.of("E6345", "E6346", "E6347", "E6348", "E6349", "E6350", "E6351", "E6352", "E6353", "E6354", "E6355"));
    }
}
