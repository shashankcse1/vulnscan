package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 721 (E7742–E7752). */
@Component
public class EnhancementBatchPhase721Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase721Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(721, 7742, 7752, 1278,
                List.of("E7742", "E7743", "E7744", "E7745", "E7746", "E7747", "E7748", "E7749", "E7750", "E7751", "E7752"));
    }
}
