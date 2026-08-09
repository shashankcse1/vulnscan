package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 553 (E5894–E5904). */
@Component
public class EnhancementBatchPhase553Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase553Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(553, 5894, 5904, 1110,
                List.of("E5894", "E5895", "E5896", "E5897", "E5898", "E5899", "E5900", "E5901", "E5902", "E5903", "E5904"));
    }
}
