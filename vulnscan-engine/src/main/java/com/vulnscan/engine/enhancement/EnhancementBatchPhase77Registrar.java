package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 77 (E0709–E0719). */
@Component
public class EnhancementBatchPhase77Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase77Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(77, 709, 719, 595,
                List.of("E0709", "E0710", "E0711", "E0712", "E0713", "E0714", "E0715", "E0716", "E0717", "E0718", "E0719"));
    }
}
