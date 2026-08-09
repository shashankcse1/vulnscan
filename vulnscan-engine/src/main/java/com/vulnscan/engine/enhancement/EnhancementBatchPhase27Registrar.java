package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 27 (E0159–E0169). */
@Component
public class EnhancementBatchPhase27Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase27Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(27, 159, 169, 545,
                List.of("E0159", "E0160", "E0161", "E0162", "E0163", "E0164", "E0165", "E0166", "E0167", "E0168", "E0169"));
    }
}
