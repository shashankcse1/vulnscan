package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 306 (E3177–E3187). */
@Component
public class EnhancementBatchPhase306Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase306Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(306, 3177, 3187, 863,
                List.of("E3177", "E3178", "E3179", "E3180", "E3181", "E3182", "E3183", "E3184", "E3185", "E3186", "E3187"));
    }
}
