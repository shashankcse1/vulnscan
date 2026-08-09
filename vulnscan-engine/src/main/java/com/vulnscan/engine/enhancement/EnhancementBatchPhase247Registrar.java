package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 247 (E2551–E2561). */
@Component
public class EnhancementBatchPhase247Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase247Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(247, 2551, 2561, 791,
                List.of("E2551", "E2552", "E2553", "E2554", "E2555", "E2556", "E2557", "E2558", "E2559", "E2560", "E2561"));
    }
}
