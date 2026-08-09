package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 376 (E3947–E3957). */
@Component
public class EnhancementBatchPhase376Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase376Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(376, 3947, 3957, 933,
                List.of("E3947", "E3948", "E3949", "E3950", "E3951", "E3952", "E3953", "E3954", "E3955", "E3956", "E3957"));
    }
}
