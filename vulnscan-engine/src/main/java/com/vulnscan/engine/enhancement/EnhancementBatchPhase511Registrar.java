package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 511 (E5432–E5442). */
@Component
public class EnhancementBatchPhase511Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase511Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(511, 5432, 5442, 1068,
                List.of("E5432", "E5433", "E5434", "E5435", "E5436", "E5437", "E5438", "E5439", "E5440", "E5441", "E5442"));
    }
}
