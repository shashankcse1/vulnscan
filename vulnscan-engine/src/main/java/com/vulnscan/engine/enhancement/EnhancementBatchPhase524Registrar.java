package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 524 (E5575–E5585). */
@Component
public class EnhancementBatchPhase524Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase524Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(524, 5575, 5585, 1081,
                List.of("E5575", "E5576", "E5577", "E5578", "E5579", "E5580", "E5581", "E5582", "E5583", "E5584", "E5585"));
    }
}
