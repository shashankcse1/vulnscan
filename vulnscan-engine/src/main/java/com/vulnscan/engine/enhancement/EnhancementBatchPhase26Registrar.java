package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 26 (E0148–E0158). */
@Component
public class EnhancementBatchPhase26Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase26Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(26, 148, 158, 544,
                List.of("E0148", "E0149", "E0150", "E0151", "E0152", "E0153", "E0154", "E0155", "E0156", "E0157", "E0158"));
    }
}
