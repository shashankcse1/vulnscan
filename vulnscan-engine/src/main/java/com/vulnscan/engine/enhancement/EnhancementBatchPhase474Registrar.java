package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 474 (E5025–E5035). */
@Component
public class EnhancementBatchPhase474Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase474Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(474, 5025, 5035, 1031,
                List.of("E5025", "E5026", "E5027", "E5028", "E5029", "E5030", "E5031", "E5032", "E5033", "E5034", "E5035"));
    }
}
