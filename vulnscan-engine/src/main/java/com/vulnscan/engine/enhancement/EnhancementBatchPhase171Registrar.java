package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 171 (E1727–E1737). */
@Component
public class EnhancementBatchPhase171Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase171Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(171, 1727, 1737, 702,
                List.of("E1727", "E1728", "E1729", "E1730", "E1731", "E1732", "E1733", "E1734", "E1735", "E1736", "E1737"));
    }
}
