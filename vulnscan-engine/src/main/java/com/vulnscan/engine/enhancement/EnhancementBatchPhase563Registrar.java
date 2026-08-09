package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 563 (E6004–E6014). */
@Component
public class EnhancementBatchPhase563Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase563Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(563, 6004, 6014, 1120,
                List.of("E6004", "E6005", "E6006", "E6007", "E6008", "E6009", "E6010", "E6011", "E6012", "E6013", "E6014"));
    }
}
