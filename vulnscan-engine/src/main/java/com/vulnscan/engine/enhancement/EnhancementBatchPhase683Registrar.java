package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 683 (E7324–E7334). */
@Component
public class EnhancementBatchPhase683Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase683Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(683, 7324, 7334, 1240,
                List.of("E7324", "E7325", "E7326", "E7327", "E7328", "E7329", "E7330", "E7331", "E7332", "E7333", "E7334"));
    }
}
