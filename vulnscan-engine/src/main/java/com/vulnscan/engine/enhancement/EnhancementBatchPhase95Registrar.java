package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 95 (E0907–E0917). */
@Component
public class EnhancementBatchPhase95Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase95Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(95, 907, 917, 613,
                List.of("E0907", "E0908", "E0909", "E0910", "E0911", "E0912", "E0913", "E0914", "E0915", "E0916", "E0917"));
    }
}
