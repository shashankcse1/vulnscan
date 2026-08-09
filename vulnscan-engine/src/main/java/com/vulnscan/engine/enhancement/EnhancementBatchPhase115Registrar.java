package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 115 (E1111–E1121). */
@Component
public class EnhancementBatchPhase115Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase115Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(115, 1111, 1121, 646,
                List.of("E1111", "E1112", "E1113", "E1114", "E1115", "E1116", "E1117", "E1118", "E1119", "E1120", "E1121"));
    }
}
