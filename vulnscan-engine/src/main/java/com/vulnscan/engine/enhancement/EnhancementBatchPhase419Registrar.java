package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 419 (E4420–E4430). */
@Component
public class EnhancementBatchPhase419Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase419Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(419, 4420, 4430, 976,
                List.of("E4420", "E4421", "E4422", "E4423", "E4424", "E4425", "E4426", "E4427", "E4428", "E4429", "E4430"));
    }
}
