package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 50 (E0412–E0422). */
@Component
public class EnhancementBatchPhase50Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase50Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(50, 412, 422, 568,
                List.of("E0412", "E0413", "E0414", "E0415", "E0416", "E0417", "E0418", "E0419", "E0420", "E0421", "E0422"));
    }
}
