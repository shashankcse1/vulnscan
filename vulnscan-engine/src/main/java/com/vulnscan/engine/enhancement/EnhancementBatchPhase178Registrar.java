package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 178 (E1804–E1814). */
@Component
public class EnhancementBatchPhase178Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase178Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(178, 1804, 1814, 709,
                List.of("E1804", "E1805", "E1806", "E1807", "E1808", "E1809", "E1810", "E1811", "E1812", "E1813", "E1814"));
    }
}
