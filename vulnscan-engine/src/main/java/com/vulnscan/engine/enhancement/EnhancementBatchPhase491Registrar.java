package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 491 (E5212–E5222). */
@Component
public class EnhancementBatchPhase491Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase491Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(491, 5212, 5222, 1048,
                List.of("E5212", "E5213", "E5214", "E5215", "E5216", "E5217", "E5218", "E5219", "E5220", "E5221", "E5222"));
    }
}
