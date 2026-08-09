package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 390 (E4101–E4111). */
@Component
public class EnhancementBatchPhase390Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase390Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(390, 4101, 4111, 947,
                List.of("E4101", "E4102", "E4103", "E4104", "E4105", "E4106", "E4107", "E4108", "E4109", "E4110", "E4111"));
    }
}
