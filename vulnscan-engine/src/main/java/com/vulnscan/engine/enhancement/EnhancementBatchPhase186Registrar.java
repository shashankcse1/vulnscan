package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 186 (E1892–E1902). */
@Component
public class EnhancementBatchPhase186Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase186Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(186, 1892, 1902, 717,
                List.of("E1892", "E1893", "E1894", "E1895", "E1896", "E1897", "E1898", "E1899", "E1900", "E1901", "E1902"));
    }
}
