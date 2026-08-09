package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 39 (E0291–E0301). */
@Component
public class EnhancementBatchPhase39Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase39Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(39, 291, 301, 557,
                List.of("E0291", "E0292", "E0293", "E0294", "E0295", "E0296", "E0297", "E0298", "E0299", "E0300", "E0301"));
    }
}
