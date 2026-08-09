package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 211 (E2155–E2165). */
@Component
public class EnhancementBatchPhase211Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase211Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(211, 2155, 2165, 755,
                List.of("E2155", "E2156", "E2157", "E2158", "E2159", "E2160", "E2161", "E2162", "E2163", "E2164", "E2165"));
    }
}
