package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 444 (E4695–E4705). */
@Component
public class EnhancementBatchPhase444Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase444Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(444, 4695, 4705, 1001,
                List.of("E4695", "E4696", "E4697", "E4698", "E4699", "E4700", "E4701", "E4702", "E4703", "E4704", "E4705"));
    }
}
