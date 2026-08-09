package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 314 (E3265–E3275). */
@Component
public class EnhancementBatchPhase314Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase314Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(314, 3265, 3275, 871,
                List.of("E3265", "E3266", "E3267", "E3268", "E3269", "E3270", "E3271", "E3272", "E3273", "E3274", "E3275"));
    }
}
