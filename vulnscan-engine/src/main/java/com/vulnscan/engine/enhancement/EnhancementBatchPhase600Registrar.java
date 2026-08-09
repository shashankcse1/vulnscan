package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 600 (E6411–E6421). */
@Component
public class EnhancementBatchPhase600Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase600Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(600, 6411, 6421, 1157,
                List.of("E6411", "E6412", "E6413", "E6414", "E6415", "E6416", "E6417", "E6418", "E6419", "E6420", "E6421"));
    }
}
