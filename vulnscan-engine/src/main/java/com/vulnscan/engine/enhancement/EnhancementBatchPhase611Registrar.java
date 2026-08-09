package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 611 (E6532–E6542). */
@Component
public class EnhancementBatchPhase611Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase611Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(611, 6532, 6542, 1168,
                List.of("E6532", "E6533", "E6534", "E6535", "E6536", "E6537", "E6538", "E6539", "E6540", "E6541", "E6542"));
    }
}
