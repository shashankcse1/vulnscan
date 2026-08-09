package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 292 (E3023–E3033). */
@Component
public class EnhancementBatchPhase292Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase292Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(292, 3023, 3033, 849,
                List.of("E3023", "E3024", "E3025", "E3026", "E3027", "E3028", "E3029", "E3030", "E3031", "E3032", "E3033"));
    }
}
