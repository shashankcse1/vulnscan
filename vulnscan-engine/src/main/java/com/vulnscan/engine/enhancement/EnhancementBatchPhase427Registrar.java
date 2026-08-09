package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 427 (E4508–E4518). */
@Component
public class EnhancementBatchPhase427Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase427Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(427, 4508, 4518, 984,
                List.of("E4508", "E4509", "E4510", "E4511", "E4512", "E4513", "E4514", "E4515", "E4516", "E4517", "E4518"));
    }
}
