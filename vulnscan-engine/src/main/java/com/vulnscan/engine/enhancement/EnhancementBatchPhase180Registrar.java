package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 180 (E1826–E1836). */
@Component
public class EnhancementBatchPhase180Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase180Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(180, 1826, 1836, 711,
                List.of("E1826", "E1827", "E1828", "E1829", "E1830", "E1831", "E1832", "E1833", "E1834", "E1835", "E1836"));
    }
}
