package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 433 (E4574–E4584). */
@Component
public class EnhancementBatchPhase433Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase433Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(433, 4574, 4584, 990,
                List.of("E4574", "E4575", "E4576", "E4577", "E4578", "E4579", "E4580", "E4581", "E4582", "E4583", "E4584"));
    }
}
