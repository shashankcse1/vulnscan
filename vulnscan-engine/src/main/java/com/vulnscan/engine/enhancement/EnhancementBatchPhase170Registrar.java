package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 170 (E1716–E1726). */
@Component
public class EnhancementBatchPhase170Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase170Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(170, 1716, 1726, 701,
                List.of("E1716", "E1717", "E1718", "E1719", "E1720", "E1721", "E1722", "E1723", "E1724", "E1725", "E1726"));
    }
}
