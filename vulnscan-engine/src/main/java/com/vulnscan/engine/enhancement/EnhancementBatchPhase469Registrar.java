package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 469 (E4970–E4980). */
@Component
public class EnhancementBatchPhase469Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase469Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(469, 4970, 4980, 1026,
                List.of("E4970", "E4971", "E4972", "E4973", "E4974", "E4975", "E4976", "E4977", "E4978", "E4979", "E4980"));
    }
}
