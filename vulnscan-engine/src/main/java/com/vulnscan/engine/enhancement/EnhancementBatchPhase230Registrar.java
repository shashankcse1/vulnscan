package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 230 (E2364–E2374). */
@Component
public class EnhancementBatchPhase230Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase230Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(230, 2364, 2374, 774,
                List.of("E2364", "E2365", "E2366", "E2367", "E2368", "E2369", "E2370", "E2371", "E2372", "E2373", "E2374"));
    }
}
