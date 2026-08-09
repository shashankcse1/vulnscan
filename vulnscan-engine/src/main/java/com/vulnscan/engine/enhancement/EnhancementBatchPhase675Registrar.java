package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 675 (E7236–E7246). */
@Component
public class EnhancementBatchPhase675Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase675Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(675, 7236, 7246, 1232,
                List.of("E7236", "E7237", "E7238", "E7239", "E7240", "E7241", "E7242", "E7243", "E7244", "E7245", "E7246"));
    }
}
