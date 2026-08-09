package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 527 (E5608–E5618). */
@Component
public class EnhancementBatchPhase527Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase527Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(527, 5608, 5618, 1084,
                List.of("E5608", "E5609", "E5610", "E5611", "E5612", "E5613", "E5614", "E5615", "E5616", "E5617", "E5618"));
    }
}
