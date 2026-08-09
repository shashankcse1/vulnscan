package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 710 (E7621–E7631). */
@Component
public class EnhancementBatchPhase710Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase710Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(710, 7621, 7631, 1267,
                List.of("E7621", "E7622", "E7623", "E7624", "E7625", "E7626", "E7627", "E7628", "E7629", "E7630", "E7631"));
    }
}
