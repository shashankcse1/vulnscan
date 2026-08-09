package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 552 (E5883–E5893). */
@Component
public class EnhancementBatchPhase552Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase552Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(552, 5883, 5893, 1109,
                List.of("E5883", "E5884", "E5885", "E5886", "E5887", "E5888", "E5889", "E5890", "E5891", "E5892", "E5893"));
    }
}
