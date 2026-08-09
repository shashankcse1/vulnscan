package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 481 (E5102–E5112). */
@Component
public class EnhancementBatchPhase481Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase481Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(481, 5102, 5112, 1038,
                List.of("E5102", "E5103", "E5104", "E5105", "E5106", "E5107", "E5108", "E5109", "E5110", "E5111", "E5112"));
    }
}
