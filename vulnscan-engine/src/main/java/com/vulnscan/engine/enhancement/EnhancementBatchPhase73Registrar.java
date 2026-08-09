package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 73 (E0665–E0675). */
@Component
public class EnhancementBatchPhase73Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase73Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(73, 665, 675, 591,
                List.of("E0665", "E0666", "E0667", "E0668", "E0669", "E0670", "E0671", "E0672", "E0673", "E0674", "E0675"));
    }
}
