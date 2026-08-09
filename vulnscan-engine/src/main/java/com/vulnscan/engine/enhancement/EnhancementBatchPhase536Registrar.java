package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 536 (E5707–E5717). */
@Component
public class EnhancementBatchPhase536Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase536Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(536, 5707, 5717, 1093,
                List.of("E5707", "E5708", "E5709", "E5710", "E5711", "E5712", "E5713", "E5714", "E5715", "E5716", "E5717"));
    }
}
