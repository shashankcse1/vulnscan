package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 172 (E1738–E1748). */
@Component
public class EnhancementBatchPhase172Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase172Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(172, 1738, 1748, 703,
                List.of("E1738", "E1739", "E1740", "E1741", "E1742", "E1743", "E1744", "E1745", "E1746", "E1747", "E1748"));
    }
}
