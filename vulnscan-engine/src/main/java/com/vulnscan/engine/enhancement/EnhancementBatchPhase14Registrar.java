package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 14 (E0016–E0026). */
@Component
public class EnhancementBatchPhase14Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase14Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(14, 16, 26, 532,
                List.of("E0016", "E0017", "E0018", "E0019", "E0020", "E0021", "E0022", "E0023", "E0024", "E0025", "E0026"));
    }
}
