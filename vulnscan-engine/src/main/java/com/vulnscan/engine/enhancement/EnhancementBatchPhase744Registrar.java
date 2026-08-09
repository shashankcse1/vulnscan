package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 744 (E7995–E8000). */
@Component
public class EnhancementBatchPhase744Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase744Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(744, 7995, 8000, 1301,
                List.of("E7995", "E7996", "E7997", "E7998", "E7999", "E8000"));
    }
}
