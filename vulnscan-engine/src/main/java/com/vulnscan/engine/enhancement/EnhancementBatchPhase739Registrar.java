package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 739 (E7940–E7950). */
@Component
public class EnhancementBatchPhase739Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase739Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(739, 7940, 7950, 1296,
                List.of("E7940", "E7941", "E7942", "E7943", "E7944", "E7945", "E7946", "E7947", "E7948", "E7949", "E7950"));
    }
}
