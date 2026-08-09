package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 127 (E1243–E1253). */
@Component
public class EnhancementBatchPhase127Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase127Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(127, 1243, 1253, 658,
                List.of("E1243", "E1244", "E1245", "E1246", "E1247", "E1248", "E1249", "E1250", "E1251", "E1252", "E1253"));
    }
}
