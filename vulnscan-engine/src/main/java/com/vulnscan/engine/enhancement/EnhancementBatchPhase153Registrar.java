package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 153 (E1529–E1539). */
@Component
public class EnhancementBatchPhase153Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase153Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(153, 1529, 1539, 684,
                List.of("E1529", "E1530", "E1531", "E1532", "E1533", "E1534", "E1535", "E1536", "E1537", "E1538", "E1539"));
    }
}
