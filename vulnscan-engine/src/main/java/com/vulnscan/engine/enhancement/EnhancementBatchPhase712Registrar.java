package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 712 (E7643–E7653). */
@Component
public class EnhancementBatchPhase712Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase712Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(712, 7643, 7653, 1269,
                List.of("E7643", "E7644", "E7645", "E7646", "E7647", "E7648", "E7649", "E7650", "E7651", "E7652", "E7653"));
    }
}
