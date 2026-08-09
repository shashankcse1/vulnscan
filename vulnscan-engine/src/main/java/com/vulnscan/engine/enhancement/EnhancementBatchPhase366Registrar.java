package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 366 (E3837–E3847). */
@Component
public class EnhancementBatchPhase366Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase366Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(366, 3837, 3847, 923,
                List.of("E3837", "E3838", "E3839", "E3840", "E3841", "E3842", "E3843", "E3844", "E3845", "E3846", "E3847"));
    }
}
