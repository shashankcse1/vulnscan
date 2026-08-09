package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 671 (E7192–E7202). */
@Component
public class EnhancementBatchPhase671Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase671Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(671, 7192, 7202, 1228,
                List.of("E7192", "E7193", "E7194", "E7195", "E7196", "E7197", "E7198", "E7199", "E7200", "E7201", "E7202"));
    }
}
