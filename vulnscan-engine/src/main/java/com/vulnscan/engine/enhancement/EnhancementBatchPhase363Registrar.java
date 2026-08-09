package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 363 (E3804–E3814). */
@Component
public class EnhancementBatchPhase363Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase363Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(363, 3804, 3814, 920,
                List.of("E3804", "E3805", "E3806", "E3807", "E3808", "E3809", "E3810", "E3811", "E3812", "E3813", "E3814"));
    }
}
