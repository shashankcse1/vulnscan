package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 641 (E6862–E6872). */
@Component
public class EnhancementBatchPhase641Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase641Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(641, 6862, 6872, 1198,
                List.of("E6862", "E6863", "E6864", "E6865", "E6866", "E6867", "E6868", "E6869", "E6870", "E6871", "E6872"));
    }
}
