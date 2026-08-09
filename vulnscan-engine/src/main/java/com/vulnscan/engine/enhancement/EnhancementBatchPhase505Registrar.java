package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 505 (E5366–E5376). */
@Component
public class EnhancementBatchPhase505Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase505Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(505, 5366, 5376, 1062,
                List.of("E5366", "E5367", "E5368", "E5369", "E5370", "E5371", "E5372", "E5373", "E5374", "E5375", "E5376"));
    }
}
