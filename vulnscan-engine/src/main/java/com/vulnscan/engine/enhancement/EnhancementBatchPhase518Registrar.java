package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 518 (E5509–E5519). */
@Component
public class EnhancementBatchPhase518Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase518Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(518, 5509, 5519, 1075,
                List.of("E5509", "E5510", "E5511", "E5512", "E5513", "E5514", "E5515", "E5516", "E5517", "E5518", "E5519"));
    }
}
