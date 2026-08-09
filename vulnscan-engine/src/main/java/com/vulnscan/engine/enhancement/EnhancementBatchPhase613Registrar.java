package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 613 (E6554–E6564). */
@Component
public class EnhancementBatchPhase613Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase613Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(613, 6554, 6564, 1170,
                List.of("E6554", "E6555", "E6556", "E6557", "E6558", "E6559", "E6560", "E6561", "E6562", "E6563", "E6564"));
    }
}
