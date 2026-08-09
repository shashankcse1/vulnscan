package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 116 (E1122–E1132). */
@Component
public class EnhancementBatchPhase116Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase116Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(116, 1122, 1132, 647,
                List.of("E1122", "E1123", "E1124", "E1125", "E1126", "E1127", "E1128", "E1129", "E1130", "E1131", "E1132"));
    }
}
