package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 464 (E4915–E4925). */
@Component
public class EnhancementBatchPhase464Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase464Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(464, 4915, 4925, 1021,
                List.of("E4915", "E4916", "E4917", "E4918", "E4919", "E4920", "E4921", "E4922", "E4923", "E4924", "E4925"));
    }
}
