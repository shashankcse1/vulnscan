package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 513 (E5454–E5464). */
@Component
public class EnhancementBatchPhase513Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase513Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(513, 5454, 5464, 1070,
                List.of("E5454", "E5455", "E5456", "E5457", "E5458", "E5459", "E5460", "E5461", "E5462", "E5463", "E5464"));
    }
}
