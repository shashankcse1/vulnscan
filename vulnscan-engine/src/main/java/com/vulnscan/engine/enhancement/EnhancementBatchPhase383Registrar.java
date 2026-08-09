package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 383 (E4024–E4034). */
@Component
public class EnhancementBatchPhase383Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase383Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(383, 4024, 4034, 940,
                List.of("E4024", "E4025", "E4026", "E4027", "E4028", "E4029", "E4030", "E4031", "E4032", "E4033", "E4034"));
    }
}
