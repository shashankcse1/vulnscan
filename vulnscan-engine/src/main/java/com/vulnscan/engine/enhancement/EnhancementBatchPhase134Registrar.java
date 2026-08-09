package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 134 (E1320–E1330). */
@Component
public class EnhancementBatchPhase134Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase134Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(134, 1320, 1330, 665,
                List.of("E1320", "E1321", "E1322", "E1323", "E1324", "E1325", "E1326", "E1327", "E1328", "E1329", "E1330"));
    }
}
