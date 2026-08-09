package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 647 (E6928–E6938). */
@Component
public class EnhancementBatchPhase647Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase647Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(647, 6928, 6938, 1204,
                List.of("E6928", "E6929", "E6930", "E6931", "E6932", "E6933", "E6934", "E6935", "E6936", "E6937", "E6938"));
    }
}
