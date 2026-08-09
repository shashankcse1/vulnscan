package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 119 (E1155–E1165). */
@Component
public class EnhancementBatchPhase119Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase119Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(119, 1155, 1165, 650,
                List.of("E1155", "E1156", "E1157", "E1158", "E1159", "E1160", "E1161", "E1162", "E1163", "E1164", "E1165"));
    }
}
