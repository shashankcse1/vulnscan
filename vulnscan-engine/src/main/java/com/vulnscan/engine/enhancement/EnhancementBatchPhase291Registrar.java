package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 291 (E3012–E3022). */
@Component
public class EnhancementBatchPhase291Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase291Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(291, 3012, 3022, 848,
                List.of("E3012", "E3013", "E3014", "E3015", "E3016", "E3017", "E3018", "E3019", "E3020", "E3021", "E3022"));
    }
}
