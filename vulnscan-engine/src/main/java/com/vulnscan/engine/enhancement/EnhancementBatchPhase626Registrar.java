package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 626 (E6697–E6707). */
@Component
public class EnhancementBatchPhase626Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase626Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(626, 6697, 6707, 1183,
                List.of("E6697", "E6698", "E6699", "E6700", "E6701", "E6702", "E6703", "E6704", "E6705", "E6706", "E6707"));
    }
}
