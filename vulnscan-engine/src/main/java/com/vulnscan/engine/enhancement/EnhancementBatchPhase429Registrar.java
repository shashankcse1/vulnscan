package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 429 (E4530–E4540). */
@Component
public class EnhancementBatchPhase429Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase429Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(429, 4530, 4540, 986,
                List.of("E4530", "E4531", "E4532", "E4533", "E4534", "E4535", "E4536", "E4537", "E4538", "E4539", "E4540"));
    }
}
