package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 184 (E1870–E1880). */
@Component
public class EnhancementBatchPhase184Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase184Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(184, 1870, 1880, 715,
                List.of("E1870", "E1871", "E1872", "E1873", "E1874", "E1875", "E1876", "E1877", "E1878", "E1879", "E1880"));
    }
}
