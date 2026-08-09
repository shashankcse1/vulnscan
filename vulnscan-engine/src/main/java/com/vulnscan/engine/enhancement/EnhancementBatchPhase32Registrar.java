package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 32 (E0214–E0224). */
@Component
public class EnhancementBatchPhase32Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase32Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(32, 214, 224, 550,
                List.of("E0214", "E0215", "E0216", "E0217", "E0218", "E0219", "E0220", "E0221", "E0222", "E0223", "E0224"));
    }
}
