package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 510 (E5421–E5431). */
@Component
public class EnhancementBatchPhase510Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase510Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(510, 5421, 5431, 1067,
                List.of("E5421", "E5422", "E5423", "E5424", "E5425", "E5426", "E5427", "E5428", "E5429", "E5430", "E5431"));
    }
}
