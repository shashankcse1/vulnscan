package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 461 (E4882–E4892). */
@Component
public class EnhancementBatchPhase461Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase461Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(461, 4882, 4892, 1018,
                List.of("E4882", "E4883", "E4884", "E4885", "E4886", "E4887", "E4888", "E4889", "E4890", "E4891", "E4892"));
    }
}
