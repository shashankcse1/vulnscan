package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 576 (E6147–E6157). */
@Component
public class EnhancementBatchPhase576Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase576Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(576, 6147, 6157, 1133,
                List.of("E6147", "E6148", "E6149", "E6150", "E6151", "E6152", "E6153", "E6154", "E6155", "E6156", "E6157"));
    }
}
