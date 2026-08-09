package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 455 (E4816–E4826). */
@Component
public class EnhancementBatchPhase455Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase455Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(455, 4816, 4826, 1012,
                List.of("E4816", "E4817", "E4818", "E4819", "E4820", "E4821", "E4822", "E4823", "E4824", "E4825", "E4826"));
    }
}
