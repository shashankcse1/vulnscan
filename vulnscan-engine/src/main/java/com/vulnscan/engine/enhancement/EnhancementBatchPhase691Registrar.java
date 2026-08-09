package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 691 (E7412–E7422). */
@Component
public class EnhancementBatchPhase691Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase691Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(691, 7412, 7422, 1248,
                List.of("E7412", "E7413", "E7414", "E7415", "E7416", "E7417", "E7418", "E7419", "E7420", "E7421", "E7422"));
    }
}
