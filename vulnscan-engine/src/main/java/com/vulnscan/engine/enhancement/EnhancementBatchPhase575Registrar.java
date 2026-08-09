package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 575 (E6136–E6146). */
@Component
public class EnhancementBatchPhase575Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase575Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(575, 6136, 6146, 1132,
                List.of("E6136", "E6137", "E6138", "E6139", "E6140", "E6141", "E6142", "E6143", "E6144", "E6145", "E6146"));
    }
}
