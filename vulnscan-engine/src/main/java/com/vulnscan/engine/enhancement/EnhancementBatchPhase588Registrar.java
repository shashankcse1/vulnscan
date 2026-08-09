package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 588 (E6279–E6289). */
@Component
public class EnhancementBatchPhase588Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase588Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(588, 6279, 6289, 1145,
                List.of("E6279", "E6280", "E6281", "E6282", "E6283", "E6284", "E6285", "E6286", "E6287", "E6288", "E6289"));
    }
}
