package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 105 (E1001–E1011). */
@Component
public class EnhancementBatchPhase105Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase105Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(105, 1001, 1011, 636,
                List.of("E1001", "E1002", "E1003", "E1004", "E1005", "E1006", "E1007", "E1008", "E1009", "E1010", "E1011"));
    }
}
