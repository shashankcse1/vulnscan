package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 70 (E0632–E0642). */
@Component
public class EnhancementBatchPhase70Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase70Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(70, 632, 642, 588,
                List.of("E0632", "E0633", "E0634", "E0635", "E0636", "E0637", "E0638", "E0639", "E0640", "E0641", "E0642"));
    }
}
