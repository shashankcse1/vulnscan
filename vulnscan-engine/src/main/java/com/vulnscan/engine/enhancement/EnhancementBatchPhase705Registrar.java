package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 705 (E7566–E7576). */
@Component
public class EnhancementBatchPhase705Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase705Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(705, 7566, 7576, 1262,
                List.of("E7566", "E7567", "E7568", "E7569", "E7570", "E7571", "E7572", "E7573", "E7574", "E7575", "E7576"));
    }
}
