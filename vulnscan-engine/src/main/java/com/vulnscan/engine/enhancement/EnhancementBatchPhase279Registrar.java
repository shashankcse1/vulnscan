package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 279 (E2903–E2913). */
@Component
public class EnhancementBatchPhase279Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase279Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(279, 2903, 2913, 823,
                List.of("E2903", "E2904", "E2905", "E2906", "E2907", "E2908", "E2909", "E2910", "E2911", "E2912", "E2913"));
    }
}
