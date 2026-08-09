package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 541 (E5762–E5772). */
@Component
public class EnhancementBatchPhase541Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase541Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(541, 5762, 5772, 1098,
                List.of("E5762", "E5763", "E5764", "E5765", "E5766", "E5767", "E5768", "E5769", "E5770", "E5771", "E5772"));
    }
}
