package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 694 (E7445–E7455). */
@Component
public class EnhancementBatchPhase694Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase694Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(694, 7445, 7455, 1251,
                List.of("E7445", "E7446", "E7447", "E7448", "E7449", "E7450", "E7451", "E7452", "E7453", "E7454", "E7455"));
    }
}
