package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 85 (E0797–E0807). */
@Component
public class EnhancementBatchPhase85Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase85Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(85, 797, 807, 603,
                List.of("E0797", "E0798", "E0799", "E0800", "E0801", "E0802", "E0803", "E0804", "E0805", "E0806", "E0807"));
    }
}
