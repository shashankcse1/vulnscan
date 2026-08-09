package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 438 (E4629–E4639). */
@Component
public class EnhancementBatchPhase438Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase438Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(438, 4629, 4639, 995,
                List.of("E4629", "E4630", "E4631", "E4632", "E4633", "E4634", "E4635", "E4636", "E4637", "E4638", "E4639"));
    }
}
