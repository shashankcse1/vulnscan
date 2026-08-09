package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 602 (E6433–E6443). */
@Component
public class EnhancementBatchPhase602Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase602Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(602, 6433, 6443, 1159,
                List.of("E6433", "E6434", "E6435", "E6436", "E6437", "E6438", "E6439", "E6440", "E6441", "E6442", "E6443"));
    }
}
