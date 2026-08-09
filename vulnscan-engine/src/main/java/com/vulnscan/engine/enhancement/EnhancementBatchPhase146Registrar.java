package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 146 (E1452–E1462). */
@Component
public class EnhancementBatchPhase146Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase146Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(146, 1452, 1462, 677,
                List.of("E1452", "E1453", "E1454", "E1455", "E1456", "E1457", "E1458", "E1459", "E1460", "E1461", "E1462"));
    }
}
