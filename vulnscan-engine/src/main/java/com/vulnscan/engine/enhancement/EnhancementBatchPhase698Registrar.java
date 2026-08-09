package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 698 (E7489–E7499). */
@Component
public class EnhancementBatchPhase698Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase698Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(698, 7489, 7499, 1255,
                List.of("E7489", "E7490", "E7491", "E7492", "E7493", "E7494", "E7495", "E7496", "E7497", "E7498", "E7499"));
    }
}
