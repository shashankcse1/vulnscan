package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 544 (E5795–E5805). */
@Component
public class EnhancementBatchPhase544Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase544Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(544, 5795, 5805, 1101,
                List.of("E5795", "E5796", "E5797", "E5798", "E5799", "E5800", "E5801", "E5802", "E5803", "E5804", "E5805"));
    }
}
