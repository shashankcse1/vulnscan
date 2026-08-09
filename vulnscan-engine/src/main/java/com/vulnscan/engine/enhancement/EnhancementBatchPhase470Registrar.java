package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 470 (E4981–E4991). */
@Component
public class EnhancementBatchPhase470Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase470Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(470, 4981, 4991, 1027,
                List.of("E4981", "E4982", "E4983", "E4984", "E4985", "E4986", "E4987", "E4988", "E4989", "E4990", "E4991"));
    }
}
