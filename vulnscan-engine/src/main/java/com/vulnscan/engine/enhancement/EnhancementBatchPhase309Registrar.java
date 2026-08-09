package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 309 (E3210–E3220). */
@Component
public class EnhancementBatchPhase309Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase309Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(309, 3210, 3220, 866,
                List.of("E3210", "E3211", "E3212", "E3213", "E3214", "E3215", "E3216", "E3217", "E3218", "E3219", "E3220"));
    }
}
