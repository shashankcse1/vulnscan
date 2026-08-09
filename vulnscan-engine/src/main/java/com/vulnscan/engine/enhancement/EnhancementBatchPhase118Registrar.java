package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 118 (E1144–E1154). */
@Component
public class EnhancementBatchPhase118Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase118Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(118, 1144, 1154, 649,
                List.of("E1144", "E1145", "E1146", "E1147", "E1148", "E1149", "E1150", "E1151", "E1152", "E1153", "E1154"));
    }
}
