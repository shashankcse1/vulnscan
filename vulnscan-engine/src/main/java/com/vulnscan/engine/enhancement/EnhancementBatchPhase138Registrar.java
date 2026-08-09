package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 138 (E1364–E1374). */
@Component
public class EnhancementBatchPhase138Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase138Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(138, 1364, 1374, 669,
                List.of("E1364", "E1365", "E1366", "E1367", "E1368", "E1369", "E1370", "E1371", "E1372", "E1373", "E1374"));
    }
}
