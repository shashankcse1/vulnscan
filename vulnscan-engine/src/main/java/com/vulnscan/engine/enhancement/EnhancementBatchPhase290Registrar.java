package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 290 (E3001–E3011). */
@Component
public class EnhancementBatchPhase290Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase290Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(290, 3001, 3011, 847,
                List.of("E3001", "E3002", "E3003", "E3004", "E3005", "E3006", "E3007", "E3008", "E3009", "E3010", "E3011"));
    }
}
