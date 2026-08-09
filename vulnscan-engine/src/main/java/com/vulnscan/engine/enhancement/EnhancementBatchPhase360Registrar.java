package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 360 (E3771–E3781). */
@Component
public class EnhancementBatchPhase360Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase360Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(360, 3771, 3781, 917,
                List.of("E3771", "E3772", "E3773", "E3774", "E3775", "E3776", "E3777", "E3778", "E3779", "E3780", "E3781"));
    }
}
