package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 724 (E7775–E7785). */
@Component
public class EnhancementBatchPhase724Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase724Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(724, 7775, 7785, 1281,
                List.of("E7775", "E7776", "E7777", "E7778", "E7779", "E7780", "E7781", "E7782", "E7783", "E7784", "E7785"));
    }
}
