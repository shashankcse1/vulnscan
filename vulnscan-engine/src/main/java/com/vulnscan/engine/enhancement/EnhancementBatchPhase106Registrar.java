package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 106 (E1012–E1022). */
@Component
public class EnhancementBatchPhase106Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase106Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(106, 1012, 1022, 637,
                List.of("E1012", "E1013", "E1014", "E1015", "E1016", "E1017", "E1018", "E1019", "E1020", "E1021", "E1022"));
    }
}
