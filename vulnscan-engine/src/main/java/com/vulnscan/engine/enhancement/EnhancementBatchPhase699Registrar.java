package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 699 (E7500–E7510). */
@Component
public class EnhancementBatchPhase699Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase699Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(699, 7500, 7510, 1256,
                List.of("E7500", "E7501", "E7502", "E7503", "E7504", "E7505", "E7506", "E7507", "E7508", "E7509", "E7510"));
    }
}
