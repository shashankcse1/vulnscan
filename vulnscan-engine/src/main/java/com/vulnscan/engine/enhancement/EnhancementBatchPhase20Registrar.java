package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 20 (E0082–E0092). */
@Component
public class EnhancementBatchPhase20Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase20Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(20, 82, 92, 538,
                List.of("E0082", "E0083", "E0084", "E0085", "E0086", "E0087", "E0088", "E0089", "E0090", "E0091", "E0092"));
    }
}
