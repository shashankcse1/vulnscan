package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 551 (E5872–E5882). */
@Component
public class EnhancementBatchPhase551Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase551Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(551, 5872, 5882, 1108,
                List.of("E5872", "E5873", "E5874", "E5875", "E5876", "E5877", "E5878", "E5879", "E5880", "E5881", "E5882"));
    }
}
