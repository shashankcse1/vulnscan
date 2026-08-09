package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 573 (E6114–E6124). */
@Component
public class EnhancementBatchPhase573Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase573Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(573, 6114, 6124, 1130,
                List.of("E6114", "E6115", "E6116", "E6117", "E6118", "E6119", "E6120", "E6121", "E6122", "E6123", "E6124"));
    }
}
