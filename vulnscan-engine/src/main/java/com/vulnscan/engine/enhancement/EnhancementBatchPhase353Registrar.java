package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 353 (E3694–E3704). */
@Component
public class EnhancementBatchPhase353Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase353Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(353, 3694, 3704, 910,
                List.of("E3694", "E3695", "E3696", "E3697", "E3698", "E3699", "E3700", "E3701", "E3702", "E3703", "E3704"));
    }
}
