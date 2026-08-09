package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 47 (E0379–E0389). */
@Component
public class EnhancementBatchPhase47Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase47Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(47, 379, 389, 565,
                List.of("E0379", "E0380", "E0381", "E0382", "E0383", "E0384", "E0385", "E0386", "E0387", "E0388", "E0389"));
    }
}
