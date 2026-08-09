package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 332 (E3463–E3473). */
@Component
public class EnhancementBatchPhase332Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase332Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(332, 3463, 3473, 889,
                List.of("E3463", "E3464", "E3465", "E3466", "E3467", "E3468", "E3469", "E3470", "E3471", "E3472", "E3473"));
    }
}
