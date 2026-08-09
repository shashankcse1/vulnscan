package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 108 (E1034–E1044). */
@Component
public class EnhancementBatchPhase108Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase108Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(108, 1034, 1044, 639,
                List.of("E1034", "E1035", "E1036", "E1037", "E1038", "E1039", "E1040", "E1041", "E1042", "E1043", "E1044"));
    }
}
