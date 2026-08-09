package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 147 (E1463–E1473). */
@Component
public class EnhancementBatchPhase147Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase147Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(147, 1463, 1473, 678,
                List.of("E1463", "E1464", "E1465", "E1466", "E1467", "E1468", "E1469", "E1470", "E1471", "E1472", "E1473"));
    }
}
