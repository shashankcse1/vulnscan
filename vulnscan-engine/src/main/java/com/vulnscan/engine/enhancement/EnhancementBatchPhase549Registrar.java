package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 549 (E5850–E5860). */
@Component
public class EnhancementBatchPhase549Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase549Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(549, 5850, 5860, 1106,
                List.of("E5850", "E5851", "E5852", "E5853", "E5854", "E5855", "E5856", "E5857", "E5858", "E5859", "E5860"));
    }
}
