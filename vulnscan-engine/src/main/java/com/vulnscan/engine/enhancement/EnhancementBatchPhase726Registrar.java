package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 726 (E7797–E7807). */
@Component
public class EnhancementBatchPhase726Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase726Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(726, 7797, 7807, 1283,
                List.of("E7797", "E7798", "E7799", "E7800", "E7801", "E7802", "E7803", "E7804", "E7805", "E7806", "E7807"));
    }
}
