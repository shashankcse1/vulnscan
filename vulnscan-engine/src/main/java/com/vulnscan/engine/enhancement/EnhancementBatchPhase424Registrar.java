package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 424 (E4475–E4485). */
@Component
public class EnhancementBatchPhase424Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase424Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(424, 4475, 4485, 981,
                List.of("E4475", "E4476", "E4477", "E4478", "E4479", "E4480", "E4481", "E4482", "E4483", "E4484", "E4485"));
    }
}
