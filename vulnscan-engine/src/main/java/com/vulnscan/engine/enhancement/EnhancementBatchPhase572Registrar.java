package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 572 (E6103–E6113). */
@Component
public class EnhancementBatchPhase572Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase572Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(572, 6103, 6113, 1129,
                List.of("E6103", "E6104", "E6105", "E6106", "E6107", "E6108", "E6109", "E6110", "E6111", "E6112", "E6113"));
    }
}
