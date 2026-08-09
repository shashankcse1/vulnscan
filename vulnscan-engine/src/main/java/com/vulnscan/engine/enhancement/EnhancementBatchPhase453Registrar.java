package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 453 (E4794–E4804). */
@Component
public class EnhancementBatchPhase453Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase453Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(453, 4794, 4804, 1010,
                List.of("E4794", "E4795", "E4796", "E4797", "E4798", "E4799", "E4800", "E4801", "E4802", "E4803", "E4804"));
    }
}
