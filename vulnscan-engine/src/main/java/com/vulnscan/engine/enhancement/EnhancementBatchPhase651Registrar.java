package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 651 (E6972–E6982). */
@Component
public class EnhancementBatchPhase651Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase651Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(651, 6972, 6982, 1208,
                List.of("E6972", "E6973", "E6974", "E6975", "E6976", "E6977", "E6978", "E6979", "E6980", "E6981", "E6982"));
    }
}
