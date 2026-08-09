package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 358 (E3749–E3759). */
@Component
public class EnhancementBatchPhase358Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase358Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(358, 3749, 3759, 915,
                List.of("E3749", "E3750", "E3751", "E3752", "E3753", "E3754", "E3755", "E3756", "E3757", "E3758", "E3759"));
    }
}
