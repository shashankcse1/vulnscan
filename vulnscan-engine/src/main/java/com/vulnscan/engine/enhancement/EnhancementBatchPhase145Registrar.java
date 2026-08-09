package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 145 (E1441–E1451). */
@Component
public class EnhancementBatchPhase145Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase145Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(145, 1441, 1451, 676,
                List.of("E1441", "E1442", "E1443", "E1444", "E1445", "E1446", "E1447", "E1448", "E1449", "E1450", "E1451"));
    }
}
