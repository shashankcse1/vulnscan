package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 686 (E7357–E7367). */
@Component
public class EnhancementBatchPhase686Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase686Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(686, 7357, 7367, 1243,
                List.of("E7357", "E7358", "E7359", "E7360", "E7361", "E7362", "E7363", "E7364", "E7365", "E7366", "E7367"));
    }
}
