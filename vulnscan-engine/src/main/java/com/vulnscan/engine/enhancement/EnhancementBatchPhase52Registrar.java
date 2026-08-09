package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 52 (E0434–E0444). */
@Component
public class EnhancementBatchPhase52Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase52Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(52, 434, 444, 570,
                List.of("E0434", "E0435", "E0436", "E0437", "E0438", "E0439", "E0440", "E0441", "E0442", "E0443", "E0444"));
    }
}
