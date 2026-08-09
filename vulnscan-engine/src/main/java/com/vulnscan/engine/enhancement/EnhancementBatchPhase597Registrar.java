package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 597 (E6378–E6388). */
@Component
public class EnhancementBatchPhase597Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase597Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(597, 6378, 6388, 1154,
                List.of("E6378", "E6379", "E6380", "E6381", "E6382", "E6383", "E6384", "E6385", "E6386", "E6387", "E6388"));
    }
}
