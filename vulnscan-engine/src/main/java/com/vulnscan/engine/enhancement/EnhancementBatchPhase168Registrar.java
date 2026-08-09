package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 168 (E1694–E1704). */
@Component
public class EnhancementBatchPhase168Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase168Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(168, 1694, 1704, 699,
                List.of("E1694", "E1695", "E1696", "E1697", "E1698", "E1699", "E1700", "E1701", "E1702", "E1703", "E1704"));
    }
}
