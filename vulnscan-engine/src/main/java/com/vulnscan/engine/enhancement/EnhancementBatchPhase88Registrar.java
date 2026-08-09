package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 88 (E0830–E0840). */
@Component
public class EnhancementBatchPhase88Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase88Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(88, 830, 840, 606,
                List.of("E0830", "E0831", "E0832", "E0833", "E0834", "E0835", "E0836", "E0837", "E0838", "E0839", "E0840"));
    }
}
