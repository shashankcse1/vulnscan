package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 323 (E3364–E3374). */
@Component
public class EnhancementBatchPhase323Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase323Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(323, 3364, 3374, 880,
                List.of("E3364", "E3365", "E3366", "E3367", "E3368", "E3369", "E3370", "E3371", "E3372", "E3373", "E3374"));
    }
}
