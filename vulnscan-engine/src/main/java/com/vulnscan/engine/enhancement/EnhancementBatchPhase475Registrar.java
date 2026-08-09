package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 475 (E5036–E5046). */
@Component
public class EnhancementBatchPhase475Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase475Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(475, 5036, 5046, 1032,
                List.of("E5036", "E5037", "E5038", "E5039", "E5040", "E5041", "E5042", "E5043", "E5044", "E5045", "E5046"));
    }
}
