package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 638 (E6829–E6839). */
@Component
public class EnhancementBatchPhase638Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase638Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(638, 6829, 6839, 1195,
                List.of("E6829", "E6830", "E6831", "E6832", "E6833", "E6834", "E6835", "E6836", "E6837", "E6838", "E6839"));
    }
}
