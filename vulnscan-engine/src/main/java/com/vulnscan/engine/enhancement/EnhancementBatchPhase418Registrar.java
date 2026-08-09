package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 418 (E4409–E4419). */
@Component
public class EnhancementBatchPhase418Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase418Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(418, 4409, 4419, 975,
                List.of("E4409", "E4410", "E4411", "E4412", "E4413", "E4414", "E4415", "E4416", "E4417", "E4418", "E4419"));
    }
}
