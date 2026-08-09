package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 656 (E7027–E7037). */
@Component
public class EnhancementBatchPhase656Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase656Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(656, 7027, 7037, 1213,
                List.of("E7027", "E7028", "E7029", "E7030", "E7031", "E7032", "E7033", "E7034", "E7035", "E7036", "E7037"));
    }
}
