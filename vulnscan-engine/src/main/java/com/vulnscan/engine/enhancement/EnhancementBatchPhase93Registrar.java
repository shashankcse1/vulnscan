package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 93 (E0885–E0895). */
@Component
public class EnhancementBatchPhase93Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase93Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(93, 885, 895, 611,
                List.of("E0885", "E0886", "E0887", "E0888", "E0889", "E0890", "E0891", "E0892", "E0893", "E0894", "E0895"));
    }
}
