package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 680 (E7291–E7301). */
@Component
public class EnhancementBatchPhase680Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase680Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(680, 7291, 7301, 1237,
                List.of("E7291", "E7292", "E7293", "E7294", "E7295", "E7296", "E7297", "E7298", "E7299", "E7300", "E7301"));
    }
}
