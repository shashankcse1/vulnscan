package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 29 (E0181–E0191). */
@Component
public class EnhancementBatchPhase29Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase29Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(29, 181, 191, 547,
                List.of("E0181", "E0182", "E0183", "E0184", "E0185", "E0186", "E0187", "E0188", "E0189", "E0190", "E0191"));
    }
}
