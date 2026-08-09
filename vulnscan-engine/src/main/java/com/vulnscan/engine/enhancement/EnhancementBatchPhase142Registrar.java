package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 142 (E1408–E1418). */
@Component
public class EnhancementBatchPhase142Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase142Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(142, 1408, 1418, 673,
                List.of("E1408", "E1409", "E1410", "E1411", "E1412", "E1413", "E1414", "E1415", "E1416", "E1417", "E1418"));
    }
}
