package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 80 (E0742–E0752). */
@Component
public class EnhancementBatchPhase80Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase80Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(80, 742, 752, 598,
                List.of("E0742", "E0743", "E0744", "E0745", "E0746", "E0747", "E0748", "E0749", "E0750", "E0751", "E0752"));
    }
}
