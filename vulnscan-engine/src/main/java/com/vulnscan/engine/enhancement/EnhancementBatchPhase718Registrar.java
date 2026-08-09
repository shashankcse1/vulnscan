package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 718 (E7709–E7719). */
@Component
public class EnhancementBatchPhase718Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase718Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(718, 7709, 7719, 1275,
                List.of("E7709", "E7710", "E7711", "E7712", "E7713", "E7714", "E7715", "E7716", "E7717", "E7718", "E7719"));
    }
}
