package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 519 (E5520–E5530). */
@Component
public class EnhancementBatchPhase519Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase519Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(519, 5520, 5530, 1076,
                List.of("E5520", "E5521", "E5522", "E5523", "E5524", "E5525", "E5526", "E5527", "E5528", "E5529", "E5530"));
    }
}
