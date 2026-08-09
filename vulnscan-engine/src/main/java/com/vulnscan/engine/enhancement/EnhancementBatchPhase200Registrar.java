package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 200 (E2034–E2044). */
@Component
public class EnhancementBatchPhase200Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase200Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(200, 2034, 2044, 744,
                List.of("E2034", "E2035", "E2036", "E2037", "E2038", "E2039", "E2040", "E2041", "E2042", "E2043", "E2044"));
    }
}
