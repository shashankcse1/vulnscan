package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 682 (E7313–E7323). */
@Component
public class EnhancementBatchPhase682Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase682Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(682, 7313, 7323, 1239,
                List.of("E7313", "E7314", "E7315", "E7316", "E7317", "E7318", "E7319", "E7320", "E7321", "E7322", "E7323"));
    }
}
