package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 126 (E1232–E1242). */
@Component
public class EnhancementBatchPhase126Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase126Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(126, 1232, 1242, 657,
                List.of("E1232", "E1233", "E1234", "E1235", "E1236", "E1237", "E1238", "E1239", "E1240", "E1241", "E1242"));
    }
}
