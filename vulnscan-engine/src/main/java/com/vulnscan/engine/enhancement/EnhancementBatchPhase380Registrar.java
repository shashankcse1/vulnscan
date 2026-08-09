package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 380 (E3991–E4001). */
@Component
public class EnhancementBatchPhase380Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase380Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(380, 3991, 4001, 937,
                List.of("E3991", "E3992", "E3993", "E3994", "E3995", "E3996", "E3997", "E3998", "E3999", "E4000", "E4001"));
    }
}
