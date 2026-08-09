package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 587 (E6268–E6278). */
@Component
public class EnhancementBatchPhase587Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase587Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(587, 6268, 6278, 1144,
                List.of("E6268", "E6269", "E6270", "E6271", "E6272", "E6273", "E6274", "E6275", "E6276", "E6277", "E6278"));
    }
}
