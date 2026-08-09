package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 440 (E4651–E4661). */
@Component
public class EnhancementBatchPhase440Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase440Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(440, 4651, 4661, 997,
                List.of("E4651", "E4652", "E4653", "E4654", "E4655", "E4656", "E4657", "E4658", "E4659", "E4660", "E4661"));
    }
}
