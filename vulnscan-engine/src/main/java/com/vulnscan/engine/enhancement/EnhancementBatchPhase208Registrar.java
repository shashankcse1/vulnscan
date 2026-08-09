package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 208 (E2122–E2132). */
@Component
public class EnhancementBatchPhase208Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase208Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(208, 2122, 2132, 752,
                List.of("E2122", "E2123", "E2124", "E2125", "E2126", "E2127", "E2128", "E2129", "E2130", "E2131", "E2132"));
    }
}
