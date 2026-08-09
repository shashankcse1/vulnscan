package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 657 (E7038–E7048). */
@Component
public class EnhancementBatchPhase657Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase657Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(657, 7038, 7048, 1214,
                List.of("E7038", "E7039", "E7040", "E7041", "E7042", "E7043", "E7044", "E7045", "E7046", "E7047", "E7048"));
    }
}
