package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 630 (E6741–E6751). */
@Component
public class EnhancementBatchPhase630Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase630Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(630, 6741, 6751, 1187,
                List.of("E6741", "E6742", "E6743", "E6744", "E6745", "E6746", "E6747", "E6748", "E6749", "E6750", "E6751"));
    }
}
