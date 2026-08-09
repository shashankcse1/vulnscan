package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 693 (E7434–E7444). */
@Component
public class EnhancementBatchPhase693Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase693Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(693, 7434, 7444, 1250,
                List.of("E7434", "E7435", "E7436", "E7437", "E7438", "E7439", "E7440", "E7441", "E7442", "E7443", "E7444"));
    }
}
