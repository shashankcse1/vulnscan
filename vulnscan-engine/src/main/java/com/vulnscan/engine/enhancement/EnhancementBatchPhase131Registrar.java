package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 131 (E1287–E1297). */
@Component
public class EnhancementBatchPhase131Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase131Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(131, 1287, 1297, 662,
                List.of("E1287", "E1288", "E1289", "E1290", "E1291", "E1292", "E1293", "E1294", "E1295", "E1296", "E1297"));
    }
}
