package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 362 (E3793–E3803). */
@Component
public class EnhancementBatchPhase362Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase362Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(362, 3793, 3803, 919,
                List.of("E3793", "E3794", "E3795", "E3796", "E3797", "E3798", "E3799", "E3800", "E3801", "E3802", "E3803"));
    }
}
