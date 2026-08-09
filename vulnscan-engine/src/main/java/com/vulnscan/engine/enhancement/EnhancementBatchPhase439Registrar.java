package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 439 (E4640–E4650). */
@Component
public class EnhancementBatchPhase439Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase439Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(439, 4640, 4650, 996,
                List.of("E4640", "E4641", "E4642", "E4643", "E4644", "E4645", "E4646", "E4647", "E4648", "E4649", "E4650"));
    }
}
