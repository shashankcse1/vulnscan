package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 498 (E5289–E5299). */
@Component
public class EnhancementBatchPhase498Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase498Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(498, 5289, 5299, 1055,
                List.of("E5289", "E5290", "E5291", "E5292", "E5293", "E5294", "E5295", "E5296", "E5297", "E5298", "E5299"));
    }
}
