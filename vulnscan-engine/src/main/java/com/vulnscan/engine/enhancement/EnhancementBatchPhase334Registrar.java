package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 334 (E3485–E3495). */
@Component
public class EnhancementBatchPhase334Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase334Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(334, 3485, 3495, 891,
                List.of("E3485", "E3486", "E3487", "E3488", "E3489", "E3490", "E3491", "E3492", "E3493", "E3494", "E3495"));
    }
}
