package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 622 (E6653–E6663). */
@Component
public class EnhancementBatchPhase622Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase622Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(622, 6653, 6663, 1179,
                List.of("E6653", "E6654", "E6655", "E6656", "E6657", "E6658", "E6659", "E6660", "E6661", "E6662", "E6663"));
    }
}
