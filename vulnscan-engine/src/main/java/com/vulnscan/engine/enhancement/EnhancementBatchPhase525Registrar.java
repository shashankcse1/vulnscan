package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 525 (E5586–E5596). */
@Component
public class EnhancementBatchPhase525Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase525Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(525, 5586, 5596, 1082,
                List.of("E5586", "E5587", "E5588", "E5589", "E5590", "E5591", "E5592", "E5593", "E5594", "E5595", "E5596"));
    }
}
