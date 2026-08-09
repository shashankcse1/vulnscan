package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 738 (E7929–E7939). */
@Component
public class EnhancementBatchPhase738Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase738Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(738, 7929, 7939, 1295,
                List.of("E7929", "E7930", "E7931", "E7932", "E7933", "E7934", "E7935", "E7936", "E7937", "E7938", "E7939"));
    }
}
