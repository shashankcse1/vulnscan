package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 151 (E1507–E1517). */
@Component
public class EnhancementBatchPhase151Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase151Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(151, 1507, 1517, 682,
                List.of("E1507", "E1508", "E1509", "E1510", "E1511", "E1512", "E1513", "E1514", "E1515", "E1516", "E1517"));
    }
}
