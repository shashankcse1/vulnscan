package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 169 (E1705–E1715). */
@Component
public class EnhancementBatchPhase169Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase169Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(169, 1705, 1715, 700,
                List.of("E1705", "E1706", "E1707", "E1708", "E1709", "E1710", "E1711", "E1712", "E1713", "E1714", "E1715"));
    }
}
