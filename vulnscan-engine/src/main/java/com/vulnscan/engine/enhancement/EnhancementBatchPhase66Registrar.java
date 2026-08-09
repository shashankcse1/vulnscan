package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 66 (E0588–E0598). */
@Component
public class EnhancementBatchPhase66Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase66Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(66, 588, 598, 584,
                List.of("E0588", "E0589", "E0590", "E0591", "E0592", "E0593", "E0594", "E0595", "E0596", "E0597", "E0598"));
    }
}
