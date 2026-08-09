package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 633 (E6774–E6784). */
@Component
public class EnhancementBatchPhase633Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase633Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(633, 6774, 6784, 1190,
                List.of("E6774", "E6775", "E6776", "E6777", "E6778", "E6779", "E6780", "E6781", "E6782", "E6783", "E6784"));
    }
}
