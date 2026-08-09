package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 111 (E1067–E1077). */
@Component
public class EnhancementBatchPhase111Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase111Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(111, 1067, 1077, 642,
                List.of("E1067", "E1068", "E1069", "E1070", "E1071", "E1072", "E1073", "E1074", "E1075", "E1076", "E1077"));
    }
}
