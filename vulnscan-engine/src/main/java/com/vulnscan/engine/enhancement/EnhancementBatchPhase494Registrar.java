package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 494 (E5245–E5255). */
@Component
public class EnhancementBatchPhase494Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase494Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(494, 5245, 5255, 1051,
                List.of("E5245", "E5246", "E5247", "E5248", "E5249", "E5250", "E5251", "E5252", "E5253", "E5254", "E5255"));
    }
}
