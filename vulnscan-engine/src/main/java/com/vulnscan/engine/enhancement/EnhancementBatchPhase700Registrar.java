package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 700 (E7511–E7521). */
@Component
public class EnhancementBatchPhase700Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase700Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(700, 7511, 7521, 1257,
                List.of("E7511", "E7512", "E7513", "E7514", "E7515", "E7516", "E7517", "E7518", "E7519", "E7520", "E7521"));
    }
}
