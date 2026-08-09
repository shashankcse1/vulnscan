package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 512 (E5443–E5453). */
@Component
public class EnhancementBatchPhase512Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase512Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(512, 5443, 5453, 1069,
                List.of("E5443", "E5444", "E5445", "E5446", "E5447", "E5448", "E5449", "E5450", "E5451", "E5452", "E5453"));
    }
}
