package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 560 (E5971–E5981). */
@Component
public class EnhancementBatchPhase560Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase560Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(560, 5971, 5981, 1117,
                List.of("E5971", "E5972", "E5973", "E5974", "E5975", "E5976", "E5977", "E5978", "E5979", "E5980", "E5981"));
    }
}
