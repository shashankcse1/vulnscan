package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 557 (E5938–E5948). */
@Component
public class EnhancementBatchPhase557Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase557Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(557, 5938, 5948, 1114,
                List.of("E5938", "E5939", "E5940", "E5941", "E5942", "E5943", "E5944", "E5945", "E5946", "E5947", "E5948"));
    }
}
