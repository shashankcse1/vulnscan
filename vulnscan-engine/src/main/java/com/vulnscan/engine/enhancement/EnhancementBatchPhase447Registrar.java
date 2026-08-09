package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 447 (E4728–E4738). */
@Component
public class EnhancementBatchPhase447Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase447Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(447, 4728, 4738, 1004,
                List.of("E4728", "E4729", "E4730", "E4731", "E4732", "E4733", "E4734", "E4735", "E4736", "E4737", "E4738"));
    }
}
