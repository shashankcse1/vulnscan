package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 732 (E7863–E7873). */
@Component
public class EnhancementBatchPhase732Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase732Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(732, 7863, 7873, 1289,
                List.of("E7863", "E7864", "E7865", "E7866", "E7867", "E7868", "E7869", "E7870", "E7871", "E7872", "E7873"));
    }
}
