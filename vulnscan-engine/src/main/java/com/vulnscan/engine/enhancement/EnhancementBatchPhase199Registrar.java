package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 199 (E2023–E2033). */
@Component
public class EnhancementBatchPhase199Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase199Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(199, 2023, 2033, 743,
                List.of("E2023", "E2024", "E2025", "E2026", "E2027", "E2028", "E2029", "E2030", "E2031", "E2032", "E2033"));
    }
}
