package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 28 (E0170–E0180). */
@Component
public class EnhancementBatchPhase28Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase28Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(28, 170, 180, 546,
                List.of("E0170", "E0171", "E0172", "E0173", "E0174", "E0175", "E0176", "E0177", "E0178", "E0179", "E0180"));
    }
}
