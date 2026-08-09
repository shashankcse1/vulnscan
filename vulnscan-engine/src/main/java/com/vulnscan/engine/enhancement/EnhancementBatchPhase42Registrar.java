package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 42 (E0324–E0334). */
@Component
public class EnhancementBatchPhase42Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase42Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(42, 324, 334, 560,
                List.of("E0324", "E0325", "E0326", "E0327", "E0328", "E0329", "E0330", "E0331", "E0332", "E0333", "E0334"));
    }
}
