package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 405 (E4266–E4276). */
@Component
public class EnhancementBatchPhase405Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase405Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(405, 4266, 4276, 962,
                List.of("E4266", "E4267", "E4268", "E4269", "E4270", "E4271", "E4272", "E4273", "E4274", "E4275", "E4276"));
    }
}
