package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 677 (E7258–E7268). */
@Component
public class EnhancementBatchPhase677Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase677Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(677, 7258, 7268, 1234,
                List.of("E7258", "E7259", "E7260", "E7261", "E7262", "E7263", "E7264", "E7265", "E7266", "E7267", "E7268"));
    }
}
