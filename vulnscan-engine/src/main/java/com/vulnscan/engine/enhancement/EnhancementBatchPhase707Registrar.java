package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 707 (E7588–E7598). */
@Component
public class EnhancementBatchPhase707Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase707Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(707, 7588, 7598, 1264,
                List.of("E7588", "E7589", "E7590", "E7591", "E7592", "E7593", "E7594", "E7595", "E7596", "E7597", "E7598"));
    }
}
