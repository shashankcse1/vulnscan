package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 702 (E7533–E7543). */
@Component
public class EnhancementBatchPhase702Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase702Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(702, 7533, 7543, 1259,
                List.of("E7533", "E7534", "E7535", "E7536", "E7537", "E7538", "E7539", "E7540", "E7541", "E7542", "E7543"));
    }
}
