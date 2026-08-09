package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 730 (E7841–E7851). */
@Component
public class EnhancementBatchPhase730Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase730Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(730, 7841, 7851, 1287,
                List.of("E7841", "E7842", "E7843", "E7844", "E7845", "E7846", "E7847", "E7848", "E7849", "E7850", "E7851"));
    }
}
