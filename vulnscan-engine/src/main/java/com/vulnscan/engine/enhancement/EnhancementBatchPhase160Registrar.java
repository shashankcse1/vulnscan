package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 160 (E1606–E1616). */
@Component
public class EnhancementBatchPhase160Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase160Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(160, 1606, 1616, 691,
                List.of("E1606", "E1607", "E1608", "E1609", "E1610", "E1611", "E1612", "E1613", "E1614", "E1615", "E1616"));
    }
}
