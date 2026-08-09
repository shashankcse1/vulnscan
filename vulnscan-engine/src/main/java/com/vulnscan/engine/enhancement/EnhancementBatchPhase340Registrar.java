package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 340 (E3551–E3561). */
@Component
public class EnhancementBatchPhase340Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase340Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(340, 3551, 3561, 897,
                List.of("E3551", "E3552", "E3553", "E3554", "E3555", "E3556", "E3557", "E3558", "E3559", "E3560", "E3561"));
    }
}
