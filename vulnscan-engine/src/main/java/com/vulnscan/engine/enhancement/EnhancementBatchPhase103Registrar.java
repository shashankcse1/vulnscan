package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 103 (E0995–E1000). */
@Component
public class EnhancementBatchPhase103Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase103Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(103, 995, 1000, 621,
                List.of("E0995", "E0996", "E0997", "E0998", "E0999", "E1000"));
    }
}
