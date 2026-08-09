package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 451 (E4772–E4782). */
@Component
public class EnhancementBatchPhase451Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase451Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(451, 4772, 4782, 1008,
                List.of("E4772", "E4773", "E4774", "E4775", "E4776", "E4777", "E4778", "E4779", "E4780", "E4781", "E4782"));
    }
}
