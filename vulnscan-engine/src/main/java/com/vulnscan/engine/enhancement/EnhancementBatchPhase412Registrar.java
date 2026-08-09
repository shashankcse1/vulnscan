package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 412 (E4343–E4353). */
@Component
public class EnhancementBatchPhase412Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase412Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(412, 4343, 4353, 969,
                List.of("E4343", "E4344", "E4345", "E4346", "E4347", "E4348", "E4349", "E4350", "E4351", "E4352", "E4353"));
    }
}
