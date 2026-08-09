package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 166 (E1672–E1682). */
@Component
public class EnhancementBatchPhase166Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase166Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(166, 1672, 1682, 697,
                List.of("E1672", "E1673", "E1674", "E1675", "E1676", "E1677", "E1678", "E1679", "E1680", "E1681", "E1682"));
    }
}
