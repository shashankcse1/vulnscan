package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 428 (E4519–E4529). */
@Component
public class EnhancementBatchPhase428Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase428Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(428, 4519, 4529, 985,
                List.of("E4519", "E4520", "E4521", "E4522", "E4523", "E4524", "E4525", "E4526", "E4527", "E4528", "E4529"));
    }
}
