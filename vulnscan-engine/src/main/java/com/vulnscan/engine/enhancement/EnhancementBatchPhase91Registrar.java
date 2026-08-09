package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 91 (E0863–E0873). */
@Component
public class EnhancementBatchPhase91Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase91Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(91, 863, 873, 609,
                List.of("E0863", "E0864", "E0865", "E0866", "E0867", "E0868", "E0869", "E0870", "E0871", "E0872", "E0873"));
    }
}
