package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 556 (E5927–E5937). */
@Component
public class EnhancementBatchPhase556Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase556Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(556, 5927, 5937, 1113,
                List.of("E5927", "E5928", "E5929", "E5930", "E5931", "E5932", "E5933", "E5934", "E5935", "E5936", "E5937"));
    }
}
