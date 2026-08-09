package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 509 (E5410–E5420). */
@Component
public class EnhancementBatchPhase509Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase509Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(509, 5410, 5420, 1066,
                List.of("E5410", "E5411", "E5412", "E5413", "E5414", "E5415", "E5416", "E5417", "E5418", "E5419", "E5420"));
    }
}
