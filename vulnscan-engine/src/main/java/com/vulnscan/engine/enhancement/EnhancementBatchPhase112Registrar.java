package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 112 (E1078–E1088). */
@Component
public class EnhancementBatchPhase112Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase112Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(112, 1078, 1088, 643,
                List.of("E1078", "E1079", "E1080", "E1081", "E1082", "E1083", "E1084", "E1085", "E1086", "E1087", "E1088"));
    }
}
