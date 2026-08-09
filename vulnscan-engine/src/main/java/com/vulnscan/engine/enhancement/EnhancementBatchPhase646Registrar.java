package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 646 (E6917–E6927). */
@Component
public class EnhancementBatchPhase646Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase646Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(646, 6917, 6927, 1203,
                List.of("E6917", "E6918", "E6919", "E6920", "E6921", "E6922", "E6923", "E6924", "E6925", "E6926", "E6927"));
    }
}
