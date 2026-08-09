package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 421 (E4442–E4452). */
@Component
public class EnhancementBatchPhase421Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase421Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(421, 4442, 4452, 978,
                List.of("E4442", "E4443", "E4444", "E4445", "E4446", "E4447", "E4448", "E4449", "E4450", "E4451", "E4452"));
    }
}
