package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 617 (E6598–E6608). */
@Component
public class EnhancementBatchPhase617Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase617Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(617, 6598, 6608, 1174,
                List.of("E6598", "E6599", "E6600", "E6601", "E6602", "E6603", "E6604", "E6605", "E6606", "E6607", "E6608"));
    }
}
