package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 632 (E6763–E6773). */
@Component
public class EnhancementBatchPhase632Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase632Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(632, 6763, 6773, 1189,
                List.of("E6763", "E6764", "E6765", "E6766", "E6767", "E6768", "E6769", "E6770", "E6771", "E6772", "E6773"));
    }
}
