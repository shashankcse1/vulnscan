package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 603 (E6444–E6454). */
@Component
public class EnhancementBatchPhase603Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase603Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(603, 6444, 6454, 1160,
                List.of("E6444", "E6445", "E6446", "E6447", "E6448", "E6449", "E6450", "E6451", "E6452", "E6453", "E6454"));
    }
}
