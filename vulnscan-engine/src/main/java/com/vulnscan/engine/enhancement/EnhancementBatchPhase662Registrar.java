package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 662 (E7093–E7103). */
@Component
public class EnhancementBatchPhase662Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase662Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(662, 7093, 7103, 1219,
                List.of("E7093", "E7094", "E7095", "E7096", "E7097", "E7098", "E7099", "E7100", "E7101", "E7102", "E7103"));
    }
}
