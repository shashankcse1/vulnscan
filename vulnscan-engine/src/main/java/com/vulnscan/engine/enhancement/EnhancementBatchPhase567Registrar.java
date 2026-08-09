package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 567 (E6048–E6058). */
@Component
public class EnhancementBatchPhase567Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase567Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(567, 6048, 6058, 1124,
                List.of("E6048", "E6049", "E6050", "E6051", "E6052", "E6053", "E6054", "E6055", "E6056", "E6057", "E6058"));
    }
}
