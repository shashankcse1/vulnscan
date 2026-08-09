package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 515 (E5476–E5486). */
@Component
public class EnhancementBatchPhase515Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase515Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(515, 5476, 5486, 1072,
                List.of("E5476", "E5477", "E5478", "E5479", "E5480", "E5481", "E5482", "E5483", "E5484", "E5485", "E5486"));
    }
}
