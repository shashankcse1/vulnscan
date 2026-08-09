package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 205 (E2089–E2099). */
@Component
public class EnhancementBatchPhase205Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase205Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(205, 2089, 2099, 749,
                List.of("E2089", "E2090", "E2091", "E2092", "E2093", "E2094", "E2095", "E2096", "E2097", "E2098", "E2099"));
    }
}
