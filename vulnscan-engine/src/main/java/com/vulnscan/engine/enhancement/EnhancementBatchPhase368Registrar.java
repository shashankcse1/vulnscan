package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 368 (E3859–E3869). */
@Component
public class EnhancementBatchPhase368Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase368Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(368, 3859, 3869, 925,
                List.of("E3859", "E3860", "E3861", "E3862", "E3863", "E3864", "E3865", "E3866", "E3867", "E3868", "E3869"));
    }
}
