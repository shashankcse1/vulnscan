package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 86 (E0808–E0818). */
@Component
public class EnhancementBatchPhase86Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase86Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(86, 808, 818, 604,
                List.of("E0808", "E0809", "E0810", "E0811", "E0812", "E0813", "E0814", "E0815", "E0816", "E0817", "E0818"));
    }
}
