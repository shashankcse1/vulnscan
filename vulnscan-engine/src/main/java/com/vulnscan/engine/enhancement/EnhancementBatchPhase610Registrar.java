package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 610 (E6521–E6531). */
@Component
public class EnhancementBatchPhase610Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase610Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(610, 6521, 6531, 1167,
                List.of("E6521", "E6522", "E6523", "E6524", "E6525", "E6526", "E6527", "E6528", "E6529", "E6530", "E6531"));
    }
}
