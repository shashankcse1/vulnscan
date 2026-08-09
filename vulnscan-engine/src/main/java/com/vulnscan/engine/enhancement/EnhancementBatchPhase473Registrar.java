package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 473 (E5014–E5024). */
@Component
public class EnhancementBatchPhase473Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase473Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(473, 5014, 5024, 1030,
                List.of("E5014", "E5015", "E5016", "E5017", "E5018", "E5019", "E5020", "E5021", "E5022", "E5023", "E5024"));
    }
}
