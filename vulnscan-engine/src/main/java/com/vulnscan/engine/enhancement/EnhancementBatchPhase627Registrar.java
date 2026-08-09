package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 627 (E6708–E6718). */
@Component
public class EnhancementBatchPhase627Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase627Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(627, 6708, 6718, 1184,
                List.of("E6708", "E6709", "E6710", "E6711", "E6712", "E6713", "E6714", "E6715", "E6716", "E6717", "E6718"));
    }
}
