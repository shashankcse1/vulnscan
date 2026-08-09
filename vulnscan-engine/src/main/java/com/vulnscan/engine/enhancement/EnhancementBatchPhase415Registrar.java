package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 415 (E4376–E4386). */
@Component
public class EnhancementBatchPhase415Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase415Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(415, 4376, 4386, 972,
                List.of("E4376", "E4377", "E4378", "E4379", "E4380", "E4381", "E4382", "E4383", "E4384", "E4385", "E4386"));
    }
}
