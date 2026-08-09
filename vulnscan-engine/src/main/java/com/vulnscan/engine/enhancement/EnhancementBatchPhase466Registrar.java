package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 466 (E4937–E4947). */
@Component
public class EnhancementBatchPhase466Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase466Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(466, 4937, 4947, 1023,
                List.of("E4937", "E4938", "E4939", "E4940", "E4941", "E4942", "E4943", "E4944", "E4945", "E4946", "E4947"));
    }
}
