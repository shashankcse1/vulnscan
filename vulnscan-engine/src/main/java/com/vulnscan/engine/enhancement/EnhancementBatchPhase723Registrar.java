package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 723 (E7764–E7774). */
@Component
public class EnhancementBatchPhase723Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase723Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(723, 7764, 7774, 1280,
                List.of("E7764", "E7765", "E7766", "E7767", "E7768", "E7769", "E7770", "E7771", "E7772", "E7773", "E7774"));
    }
}
