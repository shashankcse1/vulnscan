package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 507 (E5388–E5398). */
@Component
public class EnhancementBatchPhase507Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase507Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(507, 5388, 5398, 1064,
                List.of("E5388", "E5389", "E5390", "E5391", "E5392", "E5393", "E5394", "E5395", "E5396", "E5397", "E5398"));
    }
}
