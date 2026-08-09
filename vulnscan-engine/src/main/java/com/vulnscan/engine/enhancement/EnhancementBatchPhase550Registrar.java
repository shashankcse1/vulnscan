package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 550 (E5861–E5871). */
@Component
public class EnhancementBatchPhase550Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase550Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(550, 5861, 5871, 1107,
                List.of("E5861", "E5862", "E5863", "E5864", "E5865", "E5866", "E5867", "E5868", "E5869", "E5870", "E5871"));
    }
}
