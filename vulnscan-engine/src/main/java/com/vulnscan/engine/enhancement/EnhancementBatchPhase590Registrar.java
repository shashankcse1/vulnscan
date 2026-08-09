package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 590 (E6301–E6311). */
@Component
public class EnhancementBatchPhase590Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase590Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(590, 6301, 6311, 1147,
                List.of("E6301", "E6302", "E6303", "E6304", "E6305", "E6306", "E6307", "E6308", "E6309", "E6310", "E6311"));
    }
}
