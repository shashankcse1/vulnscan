package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 21 (E0093–E0103). */
@Component
public class EnhancementBatchPhase21Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase21Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(21, 93, 103, 539,
                List.of("E0093", "E0094", "E0095", "E0096", "E0097", "E0098", "E0099", "E0100", "E0101", "E0102", "E0103"));
    }
}
