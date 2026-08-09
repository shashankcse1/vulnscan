package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 223 (E2287–E2297). */
@Component
public class EnhancementBatchPhase223Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase223Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(223, 2287, 2297, 767,
                List.of("E2287", "E2288", "E2289", "E2290", "E2291", "E2292", "E2293", "E2294", "E2295", "E2296", "E2297"));
    }
}
