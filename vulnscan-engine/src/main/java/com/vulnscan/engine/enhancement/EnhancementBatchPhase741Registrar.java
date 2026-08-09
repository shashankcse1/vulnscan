package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 741 (E7962–E7972). */
@Component
public class EnhancementBatchPhase741Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase741Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(741, 7962, 7972, 1298,
                List.of("E7962", "E7963", "E7964", "E7965", "E7966", "E7967", "E7968", "E7969", "E7970", "E7971", "E7972"));
    }
}
