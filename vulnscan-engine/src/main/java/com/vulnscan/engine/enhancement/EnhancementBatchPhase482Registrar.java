package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 482 (E5113–E5123). */
@Component
public class EnhancementBatchPhase482Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase482Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(482, 5113, 5123, 1039,
                List.of("E5113", "E5114", "E5115", "E5116", "E5117", "E5118", "E5119", "E5120", "E5121", "E5122", "E5123"));
    }
}
