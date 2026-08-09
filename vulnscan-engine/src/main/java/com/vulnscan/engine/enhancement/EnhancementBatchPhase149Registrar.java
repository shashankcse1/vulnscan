package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 149 (E1485–E1495). */
@Component
public class EnhancementBatchPhase149Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase149Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(149, 1485, 1495, 680,
                List.of("E1485", "E1486", "E1487", "E1488", "E1489", "E1490", "E1491", "E1492", "E1493", "E1494", "E1495"));
    }
}
