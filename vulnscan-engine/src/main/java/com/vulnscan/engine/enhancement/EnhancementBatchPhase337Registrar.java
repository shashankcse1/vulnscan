package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 337 (E3518–E3528). */
@Component
public class EnhancementBatchPhase337Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase337Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(337, 3518, 3528, 894,
                List.of("E3518", "E3519", "E3520", "E3521", "E3522", "E3523", "E3524", "E3525", "E3526", "E3527", "E3528"));
    }
}
