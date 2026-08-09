package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 729 (E7830–E7840). */
@Component
public class EnhancementBatchPhase729Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase729Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(729, 7830, 7840, 1286,
                List.of("E7830", "E7831", "E7832", "E7833", "E7834", "E7835", "E7836", "E7837", "E7838", "E7839", "E7840"));
    }
}
