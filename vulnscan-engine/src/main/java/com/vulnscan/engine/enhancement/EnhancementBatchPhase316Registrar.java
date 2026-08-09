package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 316 (E3287–E3297). */
@Component
public class EnhancementBatchPhase316Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase316Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(316, 3287, 3297, 873,
                List.of("E3287", "E3288", "E3289", "E3290", "E3291", "E3292", "E3293", "E3294", "E3295", "E3296", "E3297"));
    }
}
