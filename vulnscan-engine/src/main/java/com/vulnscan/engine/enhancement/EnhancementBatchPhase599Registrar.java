package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 599 (E6400–E6410). */
@Component
public class EnhancementBatchPhase599Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase599Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(599, 6400, 6410, 1156,
                List.of("E6400", "E6401", "E6402", "E6403", "E6404", "E6405", "E6406", "E6407", "E6408", "E6409", "E6410"));
    }
}
