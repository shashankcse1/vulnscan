package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 462 (E4893–E4903). */
@Component
public class EnhancementBatchPhase462Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase462Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(462, 4893, 4903, 1019,
                List.of("E4893", "E4894", "E4895", "E4896", "E4897", "E4898", "E4899", "E4900", "E4901", "E4902", "E4903"));
    }
}
