package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 388 (E4079–E4089). */
@Component
public class EnhancementBatchPhase388Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase388Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(388, 4079, 4089, 945,
                List.of("E4079", "E4080", "E4081", "E4082", "E4083", "E4084", "E4085", "E4086", "E4087", "E4088", "E4089"));
    }
}
