package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 277 (E2881–E2891). */
@Component
public class EnhancementBatchPhase277Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase277Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(277, 2881, 2891, 821,
                List.of("E2881", "E2882", "E2883", "E2884", "E2885", "E2886", "E2887", "E2888", "E2889", "E2890", "E2891"));
    }
}
