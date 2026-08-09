package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 706 (E7577–E7587). */
@Component
public class EnhancementBatchPhase706Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase706Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(706, 7577, 7587, 1263,
                List.of("E7577", "E7578", "E7579", "E7580", "E7581", "E7582", "E7583", "E7584", "E7585", "E7586", "E7587"));
    }
}
