package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 580 (E6191–E6201). */
@Component
public class EnhancementBatchPhase580Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase580Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(580, 6191, 6201, 1137,
                List.of("E6191", "E6192", "E6193", "E6194", "E6195", "E6196", "E6197", "E6198", "E6199", "E6200", "E6201"));
    }
}
