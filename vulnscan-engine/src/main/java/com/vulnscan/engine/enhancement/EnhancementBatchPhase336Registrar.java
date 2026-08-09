package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 336 (E3507–E3517). */
@Component
public class EnhancementBatchPhase336Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase336Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(336, 3507, 3517, 893,
                List.of("E3507", "E3508", "E3509", "E3510", "E3511", "E3512", "E3513", "E3514", "E3515", "E3516", "E3517"));
    }
}
