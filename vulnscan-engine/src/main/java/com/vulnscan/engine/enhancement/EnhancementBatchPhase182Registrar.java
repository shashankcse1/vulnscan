package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 182 (E1848–E1858). */
@Component
public class EnhancementBatchPhase182Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase182Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(182, 1848, 1858, 713,
                List.of("E1848", "E1849", "E1850", "E1851", "E1852", "E1853", "E1854", "E1855", "E1856", "E1857", "E1858"));
    }
}
