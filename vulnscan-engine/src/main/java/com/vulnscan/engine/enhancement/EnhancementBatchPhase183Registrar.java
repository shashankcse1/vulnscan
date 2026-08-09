package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 183 (E1859–E1869). */
@Component
public class EnhancementBatchPhase183Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase183Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(183, 1859, 1869, 714,
                List.of("E1859", "E1860", "E1861", "E1862", "E1863", "E1864", "E1865", "E1866", "E1867", "E1868", "E1869"));
    }
}
