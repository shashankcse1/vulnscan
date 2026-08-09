package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 530 (E5641–E5651). */
@Component
public class EnhancementBatchPhase530Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase530Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(530, 5641, 5651, 1087,
                List.of("E5641", "E5642", "E5643", "E5644", "E5645", "E5646", "E5647", "E5648", "E5649", "E5650", "E5651"));
    }
}
