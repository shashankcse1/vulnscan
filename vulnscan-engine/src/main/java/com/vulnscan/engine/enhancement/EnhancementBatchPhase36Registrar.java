package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 36 (E0258–E0268). */
@Component
public class EnhancementBatchPhase36Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase36Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(36, 258, 268, 554,
                List.of("E0258", "E0259", "E0260", "E0261", "E0262", "E0263", "E0264", "E0265", "E0266", "E0267", "E0268"));
    }
}
