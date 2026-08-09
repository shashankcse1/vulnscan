package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 137 (E1353–E1363). */
@Component
public class EnhancementBatchPhase137Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase137Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(137, 1353, 1363, 668,
                List.of("E1353", "E1354", "E1355", "E1356", "E1357", "E1358", "E1359", "E1360", "E1361", "E1362", "E1363"));
    }
}
