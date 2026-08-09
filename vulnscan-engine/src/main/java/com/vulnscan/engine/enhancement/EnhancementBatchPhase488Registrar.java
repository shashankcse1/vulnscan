package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 488 (E5179–E5189). */
@Component
public class EnhancementBatchPhase488Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase488Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(488, 5179, 5189, 1045,
                List.of("E5179", "E5180", "E5181", "E5182", "E5183", "E5184", "E5185", "E5186", "E5187", "E5188", "E5189"));
    }
}
