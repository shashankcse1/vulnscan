package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 384 (E4035–E4045). */
@Component
public class EnhancementBatchPhase384Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase384Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(384, 4035, 4045, 941,
                List.of("E4035", "E4036", "E4037", "E4038", "E4039", "E4040", "E4041", "E4042", "E4043", "E4044", "E4045"));
    }
}
