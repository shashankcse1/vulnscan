package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 578 (E6169–E6179). */
@Component
public class EnhancementBatchPhase578Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase578Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(578, 6169, 6179, 1135,
                List.of("E6169", "E6170", "E6171", "E6172", "E6173", "E6174", "E6175", "E6176", "E6177", "E6178", "E6179"));
    }
}
