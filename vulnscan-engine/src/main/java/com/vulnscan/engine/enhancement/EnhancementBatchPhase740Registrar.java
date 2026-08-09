package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 740 (E7951–E7961). */
@Component
public class EnhancementBatchPhase740Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase740Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(740, 7951, 7961, 1297,
                List.of("E7951", "E7952", "E7953", "E7954", "E7955", "E7956", "E7957", "E7958", "E7959", "E7960", "E7961"));
    }
}
