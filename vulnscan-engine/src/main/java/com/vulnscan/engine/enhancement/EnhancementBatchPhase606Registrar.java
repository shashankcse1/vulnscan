package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 606 (E6477–E6487). */
@Component
public class EnhancementBatchPhase606Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase606Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(606, 6477, 6487, 1163,
                List.of("E6477", "E6478", "E6479", "E6480", "E6481", "E6482", "E6483", "E6484", "E6485", "E6486", "E6487"));
    }
}
