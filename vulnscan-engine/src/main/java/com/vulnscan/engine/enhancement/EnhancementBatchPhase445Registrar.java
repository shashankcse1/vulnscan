package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 445 (E4706–E4716). */
@Component
public class EnhancementBatchPhase445Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase445Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(445, 4706, 4716, 1002,
                List.of("E4706", "E4707", "E4708", "E4709", "E4710", "E4711", "E4712", "E4713", "E4714", "E4715", "E4716"));
    }
}
