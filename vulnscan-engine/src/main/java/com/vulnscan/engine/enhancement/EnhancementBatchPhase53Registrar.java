package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 53 (E0445–E0455). */
@Component
public class EnhancementBatchPhase53Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase53Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(53, 445, 455, 571,
                List.of("E0445", "E0446", "E0447", "E0448", "E0449", "E0450", "E0451", "E0452", "E0453", "E0454", "E0455"));
    }
}
