package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 275 (E2859–E2869). */
@Component
public class EnhancementBatchPhase275Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase275Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(275, 2859, 2869, 819,
                List.of("E2859", "E2860", "E2861", "E2862", "E2863", "E2864", "E2865", "E2866", "E2867", "E2868", "E2869"));
    }
}
