package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 653 (E6994–E7004). */
@Component
public class EnhancementBatchPhase653Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase653Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(653, 6994, 7004, 1210,
                List.of("E6994", "E6995", "E6996", "E6997", "E6998", "E6999", "E7000", "E7001", "E7002", "E7003", "E7004"));
    }
}
