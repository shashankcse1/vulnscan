package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 585 (E6246–E6256). */
@Component
public class EnhancementBatchPhase585Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase585Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(585, 6246, 6256, 1142,
                List.of("E6246", "E6247", "E6248", "E6249", "E6250", "E6251", "E6252", "E6253", "E6254", "E6255", "E6256"));
    }
}
