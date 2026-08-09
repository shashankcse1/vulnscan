package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 69 (E0621–E0631). */
@Component
public class EnhancementBatchPhase69Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase69Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(69, 621, 631, 587,
                List.of("E0621", "E0622", "E0623", "E0624", "E0625", "E0626", "E0627", "E0628", "E0629", "E0630", "E0631"));
    }
}
