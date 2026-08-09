package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 559 (E5960–E5970). */
@Component
public class EnhancementBatchPhase559Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase559Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(559, 5960, 5970, 1116,
                List.of("E5960", "E5961", "E5962", "E5963", "E5964", "E5965", "E5966", "E5967", "E5968", "E5969", "E5970"));
    }
}
