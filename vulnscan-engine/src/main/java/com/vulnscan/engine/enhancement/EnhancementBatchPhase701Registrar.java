package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 701 (E7522–E7532). */
@Component
public class EnhancementBatchPhase701Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase701Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(701, 7522, 7532, 1258,
                List.of("E7522", "E7523", "E7524", "E7525", "E7526", "E7527", "E7528", "E7529", "E7530", "E7531", "E7532"));
    }
}
