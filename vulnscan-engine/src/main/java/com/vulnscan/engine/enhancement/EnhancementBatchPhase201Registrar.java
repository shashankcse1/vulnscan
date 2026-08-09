package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 201 (E2045–E2055). */
@Component
public class EnhancementBatchPhase201Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase201Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(201, 2045, 2055, 745,
                List.of("E2045", "E2046", "E2047", "E2048", "E2049", "E2050", "E2051", "E2052", "E2053", "E2054", "E2055"));
    }
}
