package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 225 (E2309–E2319). */
@Component
public class EnhancementBatchPhase225Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase225Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(225, 2309, 2319, 769,
                List.of("E2309", "E2310", "E2311", "E2312", "E2313", "E2314", "E2315", "E2316", "E2317", "E2318", "E2319"));
    }
}
