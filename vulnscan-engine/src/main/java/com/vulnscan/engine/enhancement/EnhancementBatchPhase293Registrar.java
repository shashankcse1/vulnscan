package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 293 (E3034–E3044). */
@Component
public class EnhancementBatchPhase293Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase293Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(293, 3034, 3044, 850,
                List.of("E3034", "E3035", "E3036", "E3037", "E3038", "E3039", "E3040", "E3041", "E3042", "E3043", "E3044"));
    }
}
