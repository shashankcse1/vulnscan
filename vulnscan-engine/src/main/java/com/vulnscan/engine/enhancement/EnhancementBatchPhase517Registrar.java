package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 517 (E5498–E5508). */
@Component
public class EnhancementBatchPhase517Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase517Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(517, 5498, 5508, 1074,
                List.of("E5498", "E5499", "E5500", "E5501", "E5502", "E5503", "E5504", "E5505", "E5506", "E5507", "E5508"));
    }
}
