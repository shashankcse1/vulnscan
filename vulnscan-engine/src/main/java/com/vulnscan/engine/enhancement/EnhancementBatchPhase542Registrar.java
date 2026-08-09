package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 542 (E5773–E5783). */
@Component
public class EnhancementBatchPhase542Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase542Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(542, 5773, 5783, 1099,
                List.of("E5773", "E5774", "E5775", "E5776", "E5777", "E5778", "E5779", "E5780", "E5781", "E5782", "E5783"));
    }
}
