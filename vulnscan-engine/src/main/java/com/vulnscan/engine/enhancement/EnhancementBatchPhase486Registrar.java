package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 486 (E5157–E5167). */
@Component
public class EnhancementBatchPhase486Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase486Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(486, 5157, 5167, 1043,
                List.of("E5157", "E5158", "E5159", "E5160", "E5161", "E5162", "E5163", "E5164", "E5165", "E5166", "E5167"));
    }
}
