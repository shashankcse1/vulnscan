package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 736 (E7907–E7917). */
@Component
public class EnhancementBatchPhase736Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase736Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(736, 7907, 7917, 1293,
                List.of("E7907", "E7908", "E7909", "E7910", "E7911", "E7912", "E7913", "E7914", "E7915", "E7916", "E7917"));
    }
}
