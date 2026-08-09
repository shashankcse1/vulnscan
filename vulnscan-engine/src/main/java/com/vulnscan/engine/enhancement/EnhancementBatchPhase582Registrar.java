package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 582 (E6213–E6223). */
@Component
public class EnhancementBatchPhase582Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase582Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(582, 6213, 6223, 1139,
                List.of("E6213", "E6214", "E6215", "E6216", "E6217", "E6218", "E6219", "E6220", "E6221", "E6222", "E6223"));
    }
}
