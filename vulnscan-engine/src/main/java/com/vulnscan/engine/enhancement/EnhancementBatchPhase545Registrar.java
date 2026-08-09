package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 545 (E5806–E5816). */
@Component
public class EnhancementBatchPhase545Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase545Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(545, 5806, 5816, 1102,
                List.of("E5806", "E5807", "E5808", "E5809", "E5810", "E5811", "E5812", "E5813", "E5814", "E5815", "E5816"));
    }
}
