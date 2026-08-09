package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 83 (E0775–E0785). */
@Component
public class EnhancementBatchPhase83Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase83Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(83, 775, 785, 601,
                List.of("E0775", "E0776", "E0777", "E0778", "E0779", "E0780", "E0781", "E0782", "E0783", "E0784", "E0785"));
    }
}
