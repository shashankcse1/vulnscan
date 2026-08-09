package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 565 (E6026–E6036). */
@Component
public class EnhancementBatchPhase565Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase565Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(565, 6026, 6036, 1122,
                List.of("E6026", "E6027", "E6028", "E6029", "E6030", "E6031", "E6032", "E6033", "E6034", "E6035", "E6036"));
    }
}
