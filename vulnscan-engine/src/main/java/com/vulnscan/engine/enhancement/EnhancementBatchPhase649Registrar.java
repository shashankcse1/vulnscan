package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 649 (E6950–E6960). */
@Component
public class EnhancementBatchPhase649Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase649Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(649, 6950, 6960, 1206,
                List.of("E6950", "E6951", "E6952", "E6953", "E6954", "E6955", "E6956", "E6957", "E6958", "E6959", "E6960"));
    }
}
