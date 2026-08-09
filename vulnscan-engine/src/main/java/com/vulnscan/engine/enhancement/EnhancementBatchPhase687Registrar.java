package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 687 (E7368–E7378). */
@Component
public class EnhancementBatchPhase687Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase687Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(687, 7368, 7378, 1244,
                List.of("E7368", "E7369", "E7370", "E7371", "E7372", "E7373", "E7374", "E7375", "E7376", "E7377", "E7378"));
    }
}
