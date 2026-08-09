package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 467 (E4948–E4958). */
@Component
public class EnhancementBatchPhase467Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase467Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(467, 4948, 4958, 1024,
                List.of("E4948", "E4949", "E4950", "E4951", "E4952", "E4953", "E4954", "E4955", "E4956", "E4957", "E4958"));
    }
}
