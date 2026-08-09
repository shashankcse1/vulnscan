package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 437 (E4618–E4628). */
@Component
public class EnhancementBatchPhase437Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase437Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(437, 4618, 4628, 994,
                List.of("E4618", "E4619", "E4620", "E4621", "E4622", "E4623", "E4624", "E4625", "E4626", "E4627", "E4628"));
    }
}
