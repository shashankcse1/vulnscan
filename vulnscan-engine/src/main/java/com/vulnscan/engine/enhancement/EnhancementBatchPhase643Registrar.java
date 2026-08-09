package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 643 (E6884–E6894). */
@Component
public class EnhancementBatchPhase643Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase643Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(643, 6884, 6894, 1200,
                List.of("E6884", "E6885", "E6886", "E6887", "E6888", "E6889", "E6890", "E6891", "E6892", "E6893", "E6894"));
    }
}
