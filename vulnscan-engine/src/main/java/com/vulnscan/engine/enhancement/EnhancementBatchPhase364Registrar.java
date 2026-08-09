package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 364 (E3815–E3825). */
@Component
public class EnhancementBatchPhase364Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase364Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(364, 3815, 3825, 921,
                List.of("E3815", "E3816", "E3817", "E3818", "E3819", "E3820", "E3821", "E3822", "E3823", "E3824", "E3825"));
    }
}
