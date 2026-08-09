package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 650 (E6961–E6971). */
@Component
public class EnhancementBatchPhase650Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase650Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(650, 6961, 6971, 1207,
                List.of("E6961", "E6962", "E6963", "E6964", "E6965", "E6966", "E6967", "E6968", "E6969", "E6970", "E6971"));
    }
}
