package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 303 (E3144–E3154). */
@Component
public class EnhancementBatchPhase303Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase303Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(303, 3144, 3154, 860,
                List.of("E3144", "E3145", "E3146", "E3147", "E3148", "E3149", "E3150", "E3151", "E3152", "E3153", "E3154"));
    }
}
