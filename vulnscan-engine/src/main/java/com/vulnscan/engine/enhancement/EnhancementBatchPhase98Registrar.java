package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 98 (E0940–E0950). */
@Component
public class EnhancementBatchPhase98Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase98Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(98, 940, 950, 616,
                List.of("E0940", "E0941", "E0942", "E0943", "E0944", "E0945", "E0946", "E0947", "E0948", "E0949", "E0950"));
    }
}
