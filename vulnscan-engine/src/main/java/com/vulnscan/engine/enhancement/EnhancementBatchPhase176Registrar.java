package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 176 (E1782–E1792). */
@Component
public class EnhancementBatchPhase176Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase176Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(176, 1782, 1792, 707,
                List.of("E1782", "E1783", "E1784", "E1785", "E1786", "E1787", "E1788", "E1789", "E1790", "E1791", "E1792"));
    }
}
