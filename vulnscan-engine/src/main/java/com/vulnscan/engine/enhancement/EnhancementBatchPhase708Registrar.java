package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 708 (E7599–E7609). */
@Component
public class EnhancementBatchPhase708Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase708Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(708, 7599, 7609, 1265,
                List.of("E7599", "E7600", "E7601", "E7602", "E7603", "E7604", "E7605", "E7606", "E7607", "E7608", "E7609"));
    }
}
