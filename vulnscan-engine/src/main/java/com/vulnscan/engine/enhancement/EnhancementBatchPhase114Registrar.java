package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 114 (E1100–E1110). */
@Component
public class EnhancementBatchPhase114Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase114Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(114, 1100, 1110, 645,
                List.of("E1100", "E1101", "E1102", "E1103", "E1104", "E1105", "E1106", "E1107", "E1108", "E1109", "E1110"));
    }
}
