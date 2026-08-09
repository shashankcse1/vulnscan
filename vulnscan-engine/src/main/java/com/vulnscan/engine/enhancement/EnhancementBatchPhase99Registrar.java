package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 99 (E0951–E0961). */
@Component
public class EnhancementBatchPhase99Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase99Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(99, 951, 961, 617,
                List.of("E0951", "E0952", "E0953", "E0954", "E0955", "E0956", "E0957", "E0958", "E0959", "E0960", "E0961"));
    }
}
