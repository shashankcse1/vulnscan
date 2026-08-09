package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 188 (E1914–E1924). */
@Component
public class EnhancementBatchPhase188Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase188Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(188, 1914, 1924, 719,
                List.of("E1914", "E1915", "E1916", "E1917", "E1918", "E1919", "E1920", "E1921", "E1922", "E1923", "E1924"));
    }
}
