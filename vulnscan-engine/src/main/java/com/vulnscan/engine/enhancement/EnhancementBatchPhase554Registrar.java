package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 554 (E5905–E5915). */
@Component
public class EnhancementBatchPhase554Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase554Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(554, 5905, 5915, 1111,
                List.of("E5905", "E5906", "E5907", "E5908", "E5909", "E5910", "E5911", "E5912", "E5913", "E5914", "E5915"));
    }
}
