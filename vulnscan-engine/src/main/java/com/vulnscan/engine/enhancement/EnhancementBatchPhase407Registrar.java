package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 407 (E4288–E4298). */
@Component
public class EnhancementBatchPhase407Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase407Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(407, 4288, 4298, 964,
                List.of("E4288", "E4289", "E4290", "E4291", "E4292", "E4293", "E4294", "E4295", "E4296", "E4297", "E4298"));
    }
}
