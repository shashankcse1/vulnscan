package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 402 (E4233–E4243). */
@Component
public class EnhancementBatchPhase402Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase402Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(402, 4233, 4243, 959,
                List.of("E4233", "E4234", "E4235", "E4236", "E4237", "E4238", "E4239", "E4240", "E4241", "E4242", "E4243"));
    }
}
