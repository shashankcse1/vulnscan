package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 133 (E1309–E1319). */
@Component
public class EnhancementBatchPhase133Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase133Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(133, 1309, 1319, 664,
                List.of("E1309", "E1310", "E1311", "E1312", "E1313", "E1314", "E1315", "E1316", "E1317", "E1318", "E1319"));
    }
}
