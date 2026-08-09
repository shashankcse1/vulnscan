package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 320 (E3331–E3341). */
@Component
public class EnhancementBatchPhase320Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase320Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(320, 3331, 3341, 877,
                List.of("E3331", "E3332", "E3333", "E3334", "E3335", "E3336", "E3337", "E3338", "E3339", "E3340", "E3341"));
    }
}
