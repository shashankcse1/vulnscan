package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 107 (E1023–E1033). */
@Component
public class EnhancementBatchPhase107Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase107Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(107, 1023, 1033, 638,
                List.of("E1023", "E1024", "E1025", "E1026", "E1027", "E1028", "E1029", "E1030", "E1031", "E1032", "E1033"));
    }
}
