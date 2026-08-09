package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 471 (E4992–E5002). */
@Component
public class EnhancementBatchPhase471Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase471Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(471, 4992, 5002, 1028,
                List.of("E4992", "E4993", "E4994", "E4995", "E4996", "E4997", "E4998", "E4999", "E5000", "E5001", "E5002"));
    }
}
