package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 24 (E0126–E0136). */
@Component
public class EnhancementBatchPhase24Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase24Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(24, 126, 136, 542,
                List.of("E0126", "E0127", "E0128", "E0129", "E0130", "E0131", "E0132", "E0133", "E0134", "E0135", "E0136"));
    }
}
