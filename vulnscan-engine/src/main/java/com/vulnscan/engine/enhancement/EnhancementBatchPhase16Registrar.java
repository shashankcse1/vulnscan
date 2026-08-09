package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 16 (E0038–E0048). */
@Component
public class EnhancementBatchPhase16Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase16Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(16, 38, 48, 534,
                List.of("E0038", "E0039", "E0040", "E0041", "E0042", "E0043", "E0044", "E0045", "E0046", "E0047", "E0048"));
    }
}
