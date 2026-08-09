package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 97 (E0929–E0939). */
@Component
public class EnhancementBatchPhase97Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase97Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(97, 929, 939, 615,
                List.of("E0929", "E0930", "E0931", "E0932", "E0933", "E0934", "E0935", "E0936", "E0937", "E0938", "E0939"));
    }
}
