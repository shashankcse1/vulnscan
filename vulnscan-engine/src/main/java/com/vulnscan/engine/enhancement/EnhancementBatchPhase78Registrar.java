package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 78 (E0720–E0730). */
@Component
public class EnhancementBatchPhase78Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase78Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(78, 720, 730, 596,
                List.of("E0720", "E0721", "E0722", "E0723", "E0724", "E0725", "E0726", "E0727", "E0728", "E0729", "E0730"));
    }
}
