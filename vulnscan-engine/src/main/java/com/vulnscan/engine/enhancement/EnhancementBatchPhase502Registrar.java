package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 502 (E5333–E5343). */
@Component
public class EnhancementBatchPhase502Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase502Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(502, 5333, 5343, 1059,
                List.of("E5333", "E5334", "E5335", "E5336", "E5337", "E5338", "E5339", "E5340", "E5341", "E5342", "E5343"));
    }
}
