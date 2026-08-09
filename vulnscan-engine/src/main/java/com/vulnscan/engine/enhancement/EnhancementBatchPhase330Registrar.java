package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 330 (E3441–E3451). */
@Component
public class EnhancementBatchPhase330Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase330Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(330, 3441, 3451, 887,
                List.of("E3441", "E3442", "E3443", "E3444", "E3445", "E3446", "E3447", "E3448", "E3449", "E3450", "E3451"));
    }
}
