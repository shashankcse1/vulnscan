package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 217 (E2221–E2231). */
@Component
public class EnhancementBatchPhase217Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase217Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(217, 2221, 2231, 761,
                List.of("E2221", "E2222", "E2223", "E2224", "E2225", "E2226", "E2227", "E2228", "E2229", "E2230", "E2231"));
    }
}
