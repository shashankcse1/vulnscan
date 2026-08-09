package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 663 (E7104–E7114). */
@Component
public class EnhancementBatchPhase663Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase663Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(663, 7104, 7114, 1220,
                List.of("E7104", "E7105", "E7106", "E7107", "E7108", "E7109", "E7110", "E7111", "E7112", "E7113", "E7114"));
    }
}
