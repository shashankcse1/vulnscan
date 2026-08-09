package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 734 (E7885–E7895). */
@Component
public class EnhancementBatchPhase734Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase734Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(734, 7885, 7895, 1291,
                List.of("E7885", "E7886", "E7887", "E7888", "E7889", "E7890", "E7891", "E7892", "E7893", "E7894", "E7895"));
    }
}
