package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 539 (E5740–E5750). */
@Component
public class EnhancementBatchPhase539Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase539Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(539, 5740, 5750, 1096,
                List.of("E5740", "E5741", "E5742", "E5743", "E5744", "E5745", "E5746", "E5747", "E5748", "E5749", "E5750"));
    }
}
