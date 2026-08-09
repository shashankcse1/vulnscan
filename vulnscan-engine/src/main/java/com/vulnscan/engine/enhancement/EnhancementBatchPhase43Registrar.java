package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 43 (E0335–E0345). */
@Component
public class EnhancementBatchPhase43Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase43Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(43, 335, 345, 561,
                List.of("E0335", "E0336", "E0337", "E0338", "E0339", "E0340", "E0341", "E0342", "E0343", "E0344", "E0345"));
    }
}
