package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 404 (E4255–E4265). */
@Component
public class EnhancementBatchPhase404Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase404Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(404, 4255, 4265, 961,
                List.of("E4255", "E4256", "E4257", "E4258", "E4259", "E4260", "E4261", "E4262", "E4263", "E4264", "E4265"));
    }
}
