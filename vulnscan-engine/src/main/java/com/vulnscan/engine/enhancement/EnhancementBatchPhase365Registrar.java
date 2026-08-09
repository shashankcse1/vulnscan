package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 365 (E3826–E3836). */
@Component
public class EnhancementBatchPhase365Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase365Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(365, 3826, 3836, 922,
                List.of("E3826", "E3827", "E3828", "E3829", "E3830", "E3831", "E3832", "E3833", "E3834", "E3835", "E3836"));
    }
}
