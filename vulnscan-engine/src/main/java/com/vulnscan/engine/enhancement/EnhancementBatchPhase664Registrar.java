package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 664 (E7115–E7125). */
@Component
public class EnhancementBatchPhase664Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase664Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(664, 7115, 7125, 1221,
                List.of("E7115", "E7116", "E7117", "E7118", "E7119", "E7120", "E7121", "E7122", "E7123", "E7124", "E7125"));
    }
}
