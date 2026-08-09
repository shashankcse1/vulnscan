package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 139 (E1375–E1385). */
@Component
public class EnhancementBatchPhase139Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase139Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(139, 1375, 1385, 670,
                List.of("E1375", "E1376", "E1377", "E1378", "E1379", "E1380", "E1381", "E1382", "E1383", "E1384", "E1385"));
    }
}
