package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 373 (E3914–E3924). */
@Component
public class EnhancementBatchPhase373Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase373Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(373, 3914, 3924, 930,
                List.of("E3914", "E3915", "E3916", "E3917", "E3918", "E3919", "E3920", "E3921", "E3922", "E3923", "E3924"));
    }
}
